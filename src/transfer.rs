//! Streaming network (bridge) transfer primitives — fully streaming, never holds
//! a whole file in RAM. These are the reusable core behind `upload-file`,
//! `upload-folder`, `download-file`, the WebDAV/FUSE backends and `sync`.
//!
//! Byte progress is reported through an optional [`ProgressSink`]; when `None`,
//! progress is silently discarded. No terminal output lives here.

use anyhow::{anyhow, Result};
use bytes::Bytes;
use futures_util::StreamExt;
use rand::RngExt;
use sha2::{Digest, Sha256};
use std::sync::{Arc, Mutex};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

use crate::crypto::{self, Ctr};
use crate::network::{redact_url, NetworkApi};
use crate::progress::{noop_sink, ProgressSink};

// fs-only deps (the path-based upload / folder-create helpers).
#[cfg(feature = "fs")]
use crate::api::DriveApi;
use crate::network::PartRef;
#[cfg(feature = "fs")]
use std::path::Path;

const READ_CHUNK: usize = 1024 * 1024; // 1MB stream granularity
// Multipart applies to any source (file or live stream) above this size —
// only the single-PUT path has a hard object-size ceiling on the storage
// side, so anything bigger must be sliced regardless of where it comes from.
const MULTIPART_THRESHOLD: u64 = 100 * 1024 * 1024; // 100MB
const PART_SIZE: usize = 15 * 1024 * 1024; // 15MB
const UPLOAD_CONCURRENCY: usize = 10;
#[cfg(feature = "fs")]
const FOLDER_CREATE_RETRIES: usize = 2;
#[cfg(feature = "fs")]
const RETRY_DELAYS_MS: [u64; 2] = [500, 1000];

/// Encrypt + upload a file's bytes to the network, returning the network file id.
/// Picks single-part or multipart based on size. Shared by upload-file / upload-folder.
/// `pb` = an optional progress sink to report byte progress into (e.g. a shared
/// bar for folder uploads). When `None`, progress is discarded.
///
/// Requires the `fs` feature (reads from a filesystem path). For a non-fs source
/// use [`upload_stream_to_network`].
#[cfg(feature = "fs")]
pub async fn upload_file_to_network(
    net: &NetworkApi,
    bucket: &str,
    mnemonic: &str,
    path: &Path,
    size: u64,
    pb: Option<Arc<dyn ProgressSink>>,
) -> Result<String> {
    let mut index = [0u8; 32];
    rand::rng().fill(&mut index);
    let iv = index[0..16].to_vec();
    let key = crypto::generate_file_key(mnemonic, bucket, &index)?;
    let pb = pb.unwrap_or_else(noop_sink);

    if size > MULTIPART_THRESHOLD {
        let file = tokio::fs::File::open(path).await?;
        upload_multipart(net, bucket, size, file, &key, &iv, &index, &pb).await
    } else {
        let file = tokio::fs::File::open(path).await?;
        upload_single(net, bucket, size, file, &key, &iv, &index, &pb).await
    }
}

/// Encrypt + upload `size` bytes from an arbitrary reader (e.g. stdin, or a live
/// WebDAV/FUSE/SMB write body), returning the network file id. Picks single-part
/// or multipart based on size, same threshold as [`upload_file_to_network`] — the
/// reader only needs to be read sequentially once, so it doesn't need to be
/// seekable: multipart here reads forward and buffers each 15MB part before
/// dispatching it, rather than re-slicing an already-buffered file.
pub async fn upload_stream_to_network<R>(
    net: &NetworkApi,
    bucket: &str,
    mnemonic: &str,
    reader: R,
    size: u64,
    pb: Option<Arc<dyn ProgressSink>>,
) -> Result<String>
where
    R: AsyncRead + Unpin + Send + 'static,
{
    let mut index = [0u8; 32];
    rand::rng().fill(&mut index);
    let iv = index[0..16].to_vec();
    let key = crypto::generate_file_key(mnemonic, bucket, &index)?;
    let pb = pb.unwrap_or_else(noop_sink);
    if size > MULTIPART_THRESHOLD {
        upload_multipart(net, bucket, size, reader, &key, &iv, &index, &pb).await
    } else {
        upload_single(net, bucket, size, reader, &key, &iv, &index, &pb).await
    }
}

/// Single presigned-URL upload, body streamed straight from a reader through CTR.
async fn upload_single<R>(
    net: &NetworkApi,
    bucket: &str,
    size: u64,
    mut reader: R,
    key: &[u8; 32],
    iv: &[u8],
    index: &[u8],
    pb: &Arc<dyn ProgressSink>,
) -> Result<String>
where
    R: AsyncRead + Unpin + Send + 'static,
{
    let hasher = Arc::new(Mutex::new(Sha256::new()));
    // Plaintext bytes the reader actually delivered. The declared `size` is
    // what the storage slot and the Drive entry are created with, so the
    // source has to match it exactly (see `source_size_mismatch`).
    let read_total = Arc::new(std::sync::atomic::AtomicU64::new(0));
    // The byte count at which the body stream itself saw the source disagree
    // with `size` (EOF short of it, or data past it). Only a mismatch the
    // stream detected is reported as one: a PUT that fails before the body
    // was fully read (connection refused, an early 403/5xx) leaves this empty
    // and keeps its own error, which callers classify for retries.
    let mismatch: Arc<Mutex<Option<u64>>> = Arc::new(Mutex::new(None));
    // The reader's own failure, kept so it is reported as-is rather than as
    // the size mismatch it also causes.
    let read_err: Arc<Mutex<Option<std::io::Error>>> = Arc::new(Mutex::new(None));

    // Streaming state moved into the body producer.
    struct St<R> {
        reader: R,
        ctr: Ctr,
        hasher: Arc<Mutex<Sha256>>,
        pb: Arc<dyn ProgressSink>,
        read_total: Arc<std::sync::atomic::AtomicU64>,
        mismatch: Arc<Mutex<Option<u64>>>,
        read_err: Arc<Mutex<Option<std::io::Error>>>,
        size: u64,
        done: bool,
    }
    impl<R> St<R> {
        fn fail_mismatch(&mut self, total: u64) -> std::io::Error {
            self.done = true;
            *self.mismatch.lock().unwrap() = Some(total);
            std::io::Error::other(source_size_mismatch(self.size, total).to_string())
        }
        fn fail_read(&mut self, e: std::io::Error) -> std::io::Error {
            self.done = true;
            let copy = std::io::Error::new(e.kind(), e.to_string());
            *self.read_err.lock().unwrap() = Some(e);
            copy
        }
    }

    // An empty body is never polled, so a zero-size upload checks up front
    // that the source really is empty.
    if size == 0 {
        let mut probe = [0u8; 1];
        match reader.read(&mut probe).await {
            Ok(0) => {}
            Ok(n) => return Err(source_size_mismatch(0, n as u64)),
            Err(e) => return Err(anyhow::Error::new(e).context("reading upload source")),
        }
    }

    let start = net.start_upload(bucket, size, 1).await?;
    let slot = start
        .uploads
        .into_iter()
        .next()
        .ok_or_else(|| anyhow!("no upload slot returned"))?;
    let url = slot.url.ok_or_else(|| anyhow!("no upload url returned"))?;

    let st = St {
        reader,
        ctr: Ctr::new(key, iv),
        hasher: hasher.clone(),
        pb: pb.clone(),
        read_total: read_total.clone(),
        mismatch: mismatch.clone(),
        read_err: read_err.clone(),
        size,
        done: false,
    };

    let body = futures_util::stream::unfold(st, |mut st| async move {
        if st.done {
            return None;
        }
        let mut buf = vec![0u8; READ_CHUNK];
        match st.reader.read(&mut buf).await {
            Ok(0) => {
                // A short source must fail the PUT itself rather than leave
                // it to the transport's Content-Length bookkeeping.
                st.done = true;
                let total = st.read_total.load(std::sync::atomic::Ordering::SeqCst);
                if total < st.size {
                    let e = st.fail_mismatch(total);
                    return Some((Err(e), st));
                }
                None
            }
            Ok(n) => {
                let total = st.read_total.fetch_add(n as u64, std::sync::atomic::Ordering::SeqCst)
                    + n as u64;
                if total > st.size {
                    // Never send bytes past the declared size.
                    let e = st.fail_mismatch(total);
                    return Some((Err(e), st));
                }
                if total == st.size {
                    // With `Content-Length: size` the transport stops polling
                    // once it has `size` bytes, so an overrun starting right
                    // here would go unseen: probe for one more byte before
                    // handing over the last chunk.
                    let mut probe = [0u8; 1];
                    match st.reader.read(&mut probe).await {
                        Ok(0) => st.done = true,
                        Ok(extra) => {
                            let e = st.fail_mismatch(total + extra as u64);
                            return Some((Err(e), st));
                        }
                        Err(e) => {
                            let e = st.fail_read(e);
                            return Some((Err(e), st));
                        }
                    }
                }
                buf.truncate(n);
                st.ctr.apply(&mut buf);
                st.hasher.lock().unwrap().update(&buf);
                st.pb.inc(n as u64);
                Some((Ok::<Bytes, std::io::Error>(Bytes::from(buf)), st))
            }
            Err(e) => {
                let e = st.fail_read(e);
                Some((Err(e), st))
            }
        }
    });

    let put = net.put_stream(&url, size, body).await;
    if let Some(e) = read_err.lock().unwrap().take() {
        return Err(anyhow::Error::new(e).context("reading upload source"));
    }
    // A mismatch the body detected is the root cause of the PUT failure it
    // provokes, so it wins over the PUT's error.
    if let Some(total) = *mismatch.lock().unwrap() {
        return Err(source_size_mismatch(size, total));
    }
    // Otherwise the PUT's own error (already URL-redacted) is the real one.
    put?;
    // Defensive: a PUT can only succeed having consumed exactly `size` bytes,
    // and the body has then also probed for EOF. Never finish otherwise.
    let total = read_total.load(std::sync::atomic::Ordering::SeqCst);
    if total != size {
        return Err(source_size_mismatch(size, total));
    }

    let digest = hasher.lock().unwrap().clone().finalize();
    let hash = hex::encode(crypto::ripemd160(&digest));

    let finish = net
        .finish_upload(bucket, &hex::encode(index), &hash, &slot.uuid)
        .await?;
    Ok(finish.id)
}

/// Multipart upload: continuous CTR stream sliced into 15MB parts, PUT concurrently.
/// Generic over any sequential reader — it reads forward once and buffers each
/// part before dispatching, so it doesn't need the source to be seekable.
#[allow(clippy::too_many_arguments)]
async fn upload_multipart<R>(
    net: &NetworkApi,
    bucket: &str,
    size: u64,
    reader: R,
    key: &[u8; 32],
    iv: &[u8],
    index: &[u8],
    pb: &Arc<dyn ProgressSink>,
) -> Result<String>
where
    R: AsyncRead + Unpin + Send + 'static,
{
    upload_multipart_sized(net, bucket, size, reader, key, iv, index, pb, PART_SIZE).await
}

/// [`upload_multipart`] with an explicit part size (tests use tiny parts).
#[allow(clippy::too_many_arguments)]
async fn upload_multipart_sized<R>(
    net: &NetworkApi,
    bucket: &str,
    size: u64,
    mut reader: R,
    key: &[u8; 32],
    iv: &[u8],
    index: &[u8],
    pb: &Arc<dyn ProgressSink>,
    part_size: usize,
) -> Result<String>
where
    R: AsyncRead + Unpin + Send + 'static,
{
    let num_parts = size.div_ceil(part_size as u64) as u32;
    let start = net.start_upload(bucket, size, num_parts).await?;
    let slot = start
        .uploads
        .into_iter()
        .next()
        .ok_or_else(|| anyhow!("no upload slot returned"))?;
    let urls = slot.urls.ok_or_else(|| anyhow!("no upload urls returned"))?;
    let upload_id = slot
        .upload_id
        .ok_or_else(|| anyhow!("no UploadId returned"))?;

    if (urls.len() as u64) < num_parts as u64 {
        return Err(anyhow!(
            "startUpload returned {} presigned urls for {num_parts} parts",
            urls.len()
        ));
    }

    let mut hasher = Sha256::new();
    let mut ctr = Ctr::new(key, iv);

    // In-flight part PUTs. Bounded at UPLOAD_CONCURRENCY, so at most that many
    // parts (plus the one being filled) are held in memory. Dropping the set —
    // on any early return below — aborts every part still in flight.
    let mut tasks: tokio::task::JoinSet<Result<PartRef>> = tokio::task::JoinSet::new();
    let mut parts = Vec::with_capacity(num_parts as usize);
    let mut part_buf: Vec<u8> = Vec::with_capacity(part_size);
    let mut part_number: u32 = 1;
    let mut read_buf = vec![0u8; READ_CHUNK];
    let mut read_total: u64 = 0;

    // Note: there's no server-side "abort multipart upload" API exposed by the
    // bridge today, so on failure the incomplete multipart session on the
    // storage side lingers until it expires there; what matters is that
    // `finish` is never called, so no file entry is created.
    loop {
        // Fail fast: stop reading as soon as a part has failed, instead of
        // reading, encrypting and PUTting the rest of a doomed upload.
        reap_finished_parts(&mut tasks, &mut parts)?;
        let n = reader.read(&mut read_buf).await?;
        if n == 0 {
            break;
        }
        read_total += n as u64;
        if read_total > size {
            // Checked before encrypting/buffering, so no byte past the
            // declared size is ever dispatched.
            return Err(source_size_mismatch(size, read_total));
        }
        let mut chunk = read_buf[..n].to_vec();
        ctr.apply(&mut chunk);
        hasher.update(&chunk);
        part_buf.extend_from_slice(&chunk);

        while part_buf.len() >= part_size {
            let rest = part_buf.split_off(part_size);
            let body = std::mem::replace(&mut part_buf, rest);
            dispatch_part(net, &urls, pb, &mut tasks, &mut parts, part_number, body).await?;
            part_number += 1;
        }
    }
    if read_total < size {
        return Err(source_size_mismatch(size, read_total));
    }
    if !part_buf.is_empty() {
        let body = std::mem::take(&mut part_buf);
        dispatch_part(net, &urls, pb, &mut tasks, &mut parts, part_number, body).await?;
    }

    while let Some(joined) = tasks.join_next().await {
        parts.push(part_result(joined)?);
    }
    parts.sort_by_key(|p| p.part_number);

    let digest = hasher.finalize();
    let hash = hex::encode(crypto::ripemd160(&digest));

    let finish = net
        .finish_multipart_upload(bucket, &hex::encode(index), &hash, &slot.uuid, &upload_id, &parts)
        .await?;
    Ok(finish.id)
}

/// The error for an upload source that delivered a different number of bytes
/// than the size declared up front (which the storage slot and the Drive entry
/// are created with). `read` is the count seen when the mismatch was detected.
fn source_size_mismatch(declared: u64, read: u64) -> anyhow::Error {
    if read < declared {
        anyhow!("upload source ended early: read {read} of {declared} declared bytes")
    } else {
        anyhow!("upload source is larger than its declared size of {declared} bytes")
    }
}

fn part_result(joined: std::result::Result<Result<PartRef>, tokio::task::JoinError>) -> Result<PartRef> {
    match joined {
        Ok(r) => r,
        Err(e) => Err(anyhow!("part task panicked: {e}")),
    }
}

/// Collect parts that have already finished without waiting; returns the
/// first failure, if any.
fn reap_finished_parts(
    tasks: &mut tokio::task::JoinSet<Result<PartRef>>,
    parts: &mut Vec<PartRef>,
) -> Result<()> {
    while let Some(joined) = tasks.try_join_next() {
        parts.push(part_result(joined)?);
    }
    Ok(())
}

async fn dispatch_part(
    net: &NetworkApi,
    urls: &[String],
    pb: &Arc<dyn ProgressSink>,
    tasks: &mut tokio::task::JoinSet<Result<PartRef>>,
    parts: &mut Vec<PartRef>,
    part_number: u32,
    body: Vec<u8>,
) -> Result<()> {
    let url = urls
        .get((part_number - 1) as usize)
        .ok_or_else(|| anyhow!("missing presigned url for part {part_number}"))?
        .clone();
    // Wait for a free slot; any part finishing meanwhile is collected here,
    // so a failure surfaces before the next part is dispatched.
    reap_finished_parts(tasks, parts)?;
    while tasks.len() >= UPLOAD_CONCURRENCY {
        if let Some(joined) = tasks.join_next().await {
            parts.push(part_result(joined)?);
        }
    }
    let net = net.clone();
    let pb = pb.clone();
    let len = body.len() as u64;
    tasks.spawn(async move {
        let etag = net.put_part(&url, body).await?;
        pb.inc(len);
        Ok(PartRef { part_number, etag })
    });
    Ok(())
}

/// Stream a network file's decrypted bytes into an arbitrary writer. Reusable
/// core behind `download-file`, the WebDAV GET handler and the FUSE read path.
///
/// `range` optionally restricts output to a byte window `(start, len)`. With
/// per-shard sizes the CTR keystream is seeked to `start` and only the covering
/// shards are fetched (boundary shards byte-ranged over HTTP); otherwise it falls
/// back to decrypting from byte 0 and discarding the prefix. No progress / status
/// output — the caller owns that.
pub async fn download_file_to_writer<W>(
    net: &NetworkApi,
    mnemonic: &str,
    bucket: &str,
    file_id: &str,
    out: &mut W,
    range: Option<(u64, u64)>,
) -> Result<()>
where
    W: AsyncWrite + Unpin,
{
    let links = net.get_download_links(bucket, file_id).await?;
    if matches!(links.version, None | Some(1)) {
        return Err(anyhow!("File version 1 not supported"));
    }

    // The file's `index` is the IV source (its first 16 bytes) and a key
    // derivation input; it comes from the server, so validate it instead of
    // slicing blindly.
    let index = hex::decode(&links.index)
        .map_err(|e| anyhow!("download links returned an invalid file index: {e}"))?;
    if index.len() < 16 {
        return Err(anyhow!(
            "download links returned a file index of {} bytes (need at least 16)",
            index.len()
        ));
    }
    let iv = &index[0..16];
    let key = crypto::generate_file_key(mnemonic, bucket, &index)?;

    let mut shards = links.shards.clone();
    shards.sort_by_key(|s| s.index);

    let mut ctr = Ctr::new(&key, iv);

    let (start, end) = match range {
        // Exclusive byte window `[start, end)`, clamped to the file size.
        Some((start, len)) => {
            let start = start.min(links.size);
            (start, start.saturating_add(len).min(links.size))
        }
        // Whole file.
        None => (0, links.size),
    };
    if end <= start {
        out.flush().await?;
        return Ok(());
    }
    // Every path below must write exactly `end - start` bytes: storage
    // answering a short (or empty) body with 200, or a longer one, must not
    // turn into a silently truncated or padded file.
    let expected = end - start;
    let mut written: u64 = 0;

    // The whole file is one continuous CTR stream sliced into shards (ordered by
    // `index`). With per-shard sizes we can seek the keystream to `start`, skip
    // shards entirely below the window, and byte-range the boundary shards over
    // HTTP — so a partial read only fetches the covered bytes. A single-shard
    // file needs no per-shard size (the shard spans the whole file); a
    // multi-shard file whose sizes the API omitted falls back to decrypting
    // from byte 0 and discarding the prefix (correct, but re-fetches it).
    let sizes_known = shards.len() == 1 || shards.iter().all(|s| s.size > 0);

    if sizes_known {
        ctr.seek(start);
        let mut base: u64 = 0;
        for shard in &shards {
            let ssize = if shards.len() == 1 { links.size } else { shard.size };
            let shard_start = base;
            let shard_end = base
                .checked_add(ssize)
                .ok_or_else(|| anyhow!("download links returned overflowing shard sizes"))?; // exclusive
            base = shard_end;
            if shard_end <= start {
                continue; // entirely before the window
            }
            if shard_start >= end {
                break; // entirely after the window
            }
            let ov_start = start.max(shard_start);
            let ov_end = end.min(shard_end); // exclusive
            let local_start = ov_start - shard_start;
            let local_end_incl = ov_end - shard_start - 1; // inclusive, S3 semantics
            let whole = local_start == 0 && ov_end == shard_end;
            let resp = if whole {
                net.download_shard_stream(&shard.url).await?
            } else {
                net.download_shard_range_stream(&shard.url, local_start, local_end_incl)
                    .await?
            };
            let want = ov_end - ov_start;
            let mut got: u64 = 0;
            let mut stream = resp.bytes_stream();
            while let Some(chunk) = stream.next().await {
                let mut bytes = chunk.map_err(redact_url)?.to_vec();
                got += bytes.len() as u64;
                if got > want {
                    return Err(shard_length_mismatch(shard.index, want, got, true));
                }
                ctr.apply(&mut bytes);
                out.write_all(&bytes).await?;
            }
            if got < want {
                return Err(shard_length_mismatch(shard.index, want, got, false));
            }
            written += got;
        }
    } else {
        // Fallback: multi-shard file with unknown sizes. Decrypt continuously
        // from the start and skip the prefix bytes before `start`. Per-shard
        // lengths are unknown here, so only the total ciphertext is checked.
        let mut to_skip = start;
        let mut remaining = expected;
        let mut consumed: u64 = 0;
        'shards: for shard in &shards {
            let resp = net.download_shard_stream(&shard.url).await?;
            let mut stream = resp.bytes_stream();
            while let Some(chunk) = stream.next().await {
                let mut bytes = chunk.map_err(redact_url)?.to_vec();
                consumed += bytes.len() as u64;
                if consumed > links.size {
                    return Err(anyhow!(
                        "download size mismatch: storage returned more than the file's {} bytes",
                        links.size
                    ));
                }
                ctr.apply(&mut bytes);
                let mut slice: &[u8] = &bytes;
                if to_skip > 0 {
                    let drop = (to_skip as usize).min(slice.len());
                    slice = &slice[drop..];
                    to_skip -= drop as u64;
                }
                let take = (remaining as usize).min(slice.len());
                slice = &slice[..take];
                remaining -= take as u64;
                if !slice.is_empty() {
                    out.write_all(slice).await?;
                    written += take as u64;
                }
                // A range ending before EOF stops early; a read up to EOF
                // keeps draining so surplus bytes are detected.
                if remaining == 0 && end < links.size {
                    break 'shards;
                }
            }
        }
    }
    if written != expected {
        return Err(anyhow!(
            "download size mismatch: expected {expected} bytes, got {written}"
        ));
    }
    out.flush().await?;
    Ok(())
}

/// The error for a shard (or shard range) body whose length differs from the
/// length the download links promised.
fn shard_length_mismatch(shard: i64, want: u64, got: u64, longer: bool) -> anyhow::Error {
    if longer {
        anyhow!("download size mismatch: shard {shard} returned more than the expected {want} bytes")
    } else {
        anyhow!("download size mismatch: shard {shard} returned {got} of {want} expected bytes")
    }
}

/// Create a folder, retrying transient failures. If the API reports the folder
/// already exists, looks up and returns the *existing* folder's uuid instead of
/// giving up — paginating the parent's subfolders (via [`DriveApi::folder_subfolders_page`])
/// and matching by exact name, the same "list children, match by name" pattern
/// `internxt-cli-rust`'s serve-tree cache-miss fallback uses. This lets callers keep
/// using the returned uuid as a parent for further creates, instead of treating a
/// name collision as a hard failure. Returns `Ok(None)` only if that lookup fails to
/// find a match (e.g. a race where the folder was renamed/deleted between the
/// conflict and the lookup) or after non-conflict retries are exhausted.
///
/// Requires the `fs` feature (uses `tokio::time` for retry backoff).
#[cfg(feature = "fs")]
pub async fn create_folder_with_retry(
    api: &DriveApi,
    token: &str,
    name: &str,
    parent_uuid: &str,
) -> Result<Option<String>> {
    for attempt in 0..=FOLDER_CREATE_RETRIES {
        match api.create_folder(token, name, parent_uuid).await {
            // `create_folder` only returns `Ok` with a non-empty uuid; a reply
            // without one is an error, which takes the retry below (where a
            // folder that was in fact created resolves via "already exists").
            Ok(v) => return Ok(v["uuid"].as_str().map(str::to_string)),
            Err(e) => {
                if e.to_string().to_lowercase().contains("already exists") {
                    return find_existing_folder(api, token, parent_uuid, name).await;
                }
                if attempt < FOLDER_CREATE_RETRIES {
                    tokio::time::sleep(std::time::Duration::from_millis(RETRY_DELAYS_MS[attempt]))
                        .await;
                } else {
                    return Err(e);
                }
            }
        }
    }
    Ok(None)
}

/// Look up a direct subfolder of `parent_uuid` by exact (plain) name, paging
/// through [`DriveApi::folder_subfolders_page`] until a match is found or the
/// listing is exhausted. Only `EXISTS` entries are listed, so a trashed/deleted
/// folder with the same name doesn't count as a collision.
#[cfg(feature = "fs")]
async fn find_existing_folder(
    api: &DriveApi,
    token: &str,
    parent_uuid: &str,
    name: &str,
) -> Result<Option<String>> {
    let mut from: Option<crate::api::PageCursor> = None;
    let mut guard = crate::api::PageGuard::default();
    loop {
        let page = api
            .folder_subfolders_page(token, parent_uuid, from.as_ref())
            .await?;
        for item in &page.items {
            let plain_name = item.get("plainName").and_then(|s| s.as_str()).unwrap_or("");
            if plain_name == name {
                let uuid = item.get("uuid").and_then(|s| s.as_str()).unwrap_or_default();
                if !uuid.is_empty() {
                    return Ok(Some(uuid.to_string()));
                }
            }
        }
        match page.next {
            Some(next) => {
                guard.advance("subfolder lookup", &next)?;
                from = Some(next);
            }
            None => return Ok(None),
        }
    }
}

/// Tests for `create_folder_with_retry`'s "already exists" handling. `DriveApi`
/// has no mock/injection seam and this crate has no HTTP-mocking dev-dependency,
/// so these spin up a tiny hand-rolled HTTP/1.1 server on localhost and point
/// `DriveApi` at it via the `DRIVE_NEW_API_URL` env override (read fresh on every
/// `DriveApi::new()` call, see `config::drive_api_url`). Each mocked response sets
/// `Connection: close` so the client opens a fresh connection per call, keeping
/// "which request is this" trivial without a real request router.
#[cfg(all(test, feature = "fs"))]
mod tests {
    use super::*;
    use std::io::{Read, Write};
    use std::net::TcpListener;

    /// Serialize access to the `DRIVE_NEW_API_URL` env var: tests in this module
    /// run in separate threads by default, and the var is process-global.
    static ENV_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

    fn find_subslice(hay: &[u8], needle: &[u8]) -> Option<usize> {
        hay.windows(needle.len()).position(|w| w == needle)
    }

    fn read_request(stream: &mut std::net::TcpStream) -> String {
        stream
            .set_read_timeout(Some(std::time::Duration::from_millis(1000)))
            .ok();
        let mut buf = Vec::new();
        let mut chunk = [0u8; 4096];
        loop {
            match stream.read(&mut chunk) {
                Ok(0) => break,
                Ok(n) => {
                    buf.extend_from_slice(&chunk[..n]);
                    if let Some(pos) = find_subslice(&buf, b"\r\n\r\n") {
                        let header_str = String::from_utf8_lossy(&buf[..pos]).to_string();
                        let cl: usize = header_str
                            .lines()
                            .find_map(|l| {
                                let lower = l.to_lowercase();
                                lower.strip_prefix("content-length:").map(|v| v.trim().parse().unwrap_or(0))
                            })
                            .unwrap_or(0);
                        if buf.len() >= pos + 4 + cl {
                            break;
                        }
                    }
                }
                Err(_) => break,
            }
        }
        String::from_utf8_lossy(&buf).to_string()
    }

    /// Spins up a background thread serving `responses.len()` sequential
    /// connections, in order, then returns the `http://host:port` base to point
    /// `DriveApi` at.
    fn mock_server(responses: Vec<(u16, &'static str, String)>) -> String {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        std::thread::spawn(move || {
            for (status, reason, body) in responses {
                if let Ok((mut stream, _)) = listener.accept() {
                    let _req = read_request(&mut stream);
                    let resp = format!(
                        "HTTP/1.1 {status} {reason}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = stream.write_all(resp.as_bytes());
                    let _ = stream.flush();
                }
            }
        });
        format!("http://{addr}")
    }

    #[tokio::test]
    async fn already_exists_resolves_to_existing_uuid() {
        let _guard = ENV_LOCK.lock().await;
        let base = mock_server(vec![
            (
                409,
                "Conflict",
                r#"{"message":"Folder already exists"}"#.to_string(),
            ),
            (
                200,
                "OK",
                r#"{"folders":[{"uuid":"existing-uuid","plainName":"docs","status":"EXISTS"}]}"#
                    .to_string(),
            ),
        ]);
        unsafe { std::env::set_var("DRIVE_NEW_API_URL", &base) };
        let api = DriveApi::new();
        let result = create_folder_with_retry(&api, "tok", "docs", "parent-uuid")
            .await
            .unwrap();
        unsafe { std::env::remove_var("DRIVE_NEW_API_URL") };
        assert_eq!(result, Some("existing-uuid".to_string()));
    }

    #[tokio::test]
    async fn already_exists_but_lookup_finds_no_match_returns_none() {
        let _guard = ENV_LOCK.lock().await;
        let base = mock_server(vec![
            (
                409,
                "Conflict",
                r#"{"message":"Folder already exists"}"#.to_string(),
            ),
            (200, "OK", r#"{"folders":[]}"#.to_string()),
        ]);
        unsafe { std::env::set_var("DRIVE_NEW_API_URL", &base) };
        let api = DriveApi::new();
        let result = create_folder_with_retry(&api, "tok", "docs", "parent-uuid")
            .await
            .unwrap();
        unsafe { std::env::remove_var("DRIVE_NEW_API_URL") };
        assert_eq!(result, None);
    }

    #[tokio::test]
    async fn already_exists_skips_non_exists_status_and_paginates() {
        let _guard = ENV_LOCK.lock().await;
        // Page 1 carries a nextCursor (forces a second page) and no live match
        // (one matches by name but is TRASHED, so it must not count); page 2 has
        // the real match.
        let mut page1_items = vec![
            r#"{"uuid":"trashed-uuid","plainName":"docs","status":"TRASHED"}"#.to_string(),
        ];
        for i in 0..49 {
            page1_items.push(format!(r#"{{"uuid":"other-{i}","plainName":"other-{i}","status":"EXISTS"}}"#));
        }
        let page1 = format!(
            r#"{{"folders":[{}],"nextCursor":"page-2"}}"#,
            page1_items.join(",")
        );
        let page2 =
            r#"{"folders":[{"uuid":"real-uuid","plainName":"docs","status":"EXISTS"}]}"#.to_string();
        let base = mock_server(vec![
            (
                409,
                "Conflict",
                r#"{"message":"Folder already exists"}"#.to_string(),
            ),
            (200, "OK", page1),
            (200, "OK", page2),
        ]);
        unsafe { std::env::set_var("DRIVE_NEW_API_URL", &base) };
        let api = DriveApi::new();
        let result = create_folder_with_retry(&api, "tok", "docs", "parent-uuid")
            .await
            .unwrap();
        unsafe { std::env::remove_var("DRIVE_NEW_API_URL") };
        assert_eq!(result, Some("real-uuid".to_string()));
    }

    #[tokio::test]
    async fn create_succeeds_returns_new_uuid_without_lookup() {
        let _guard = ENV_LOCK.lock().await;
        let base = mock_server(vec![(
            200,
            "OK",
            r#"{"uuid":"brand-new-uuid","plainName":"docs"}"#.to_string(),
        )]);
        unsafe { std::env::set_var("DRIVE_NEW_API_URL", &base) };
        let api = DriveApi::new();
        let result = create_folder_with_retry(&api, "tok", "docs", "parent-uuid")
            .await
            .unwrap();
        unsafe { std::env::remove_var("DRIVE_NEW_API_URL") };
        assert_eq!(result, Some("brand-new-uuid".to_string()));
    }

    /// A 2xx create whose body has no usable uuid must never hand back `""`
    /// as the new folder's uuid. The folder may well exist server-side, so the
    /// retry runs into "already exists" and resolves the real uuid.
    #[tokio::test]
    async fn create_without_uuid_never_returns_an_empty_uuid() {
        let _guard = ENV_LOCK.lock().await;
        let base = mock_server(vec![
            (200, "OK", r#"{"plainName":"docs"}"#.to_string()),
            (
                409,
                "Conflict",
                r#"{"message":"Folder already exists"}"#.to_string(),
            ),
            (
                200,
                "OK",
                r#"{"folders":[{"uuid":"existing-uuid","plainName":"docs","status":"EXISTS"}]}"#
                    .to_string(),
            ),
        ]);
        unsafe { std::env::set_var("DRIVE_NEW_API_URL", &base) };
        let api = DriveApi::new();
        let result = create_folder_with_retry(&api, "tok", "docs", "parent-uuid").await;
        unsafe { std::env::remove_var("DRIVE_NEW_API_URL") };
        assert_eq!(result.unwrap(), Some("existing-uuid".to_string()));
    }

    /// An in-memory, non-seekable `AsyncRead` — stands in for a live WebDAV/FUSE
    /// write body, which (unlike a file) can only be read forward once.
    struct SliceReader {
        data: Vec<u8>,
        pos: usize,
    }

    impl AsyncRead for SliceReader {
        fn poll_read(
            mut self: std::pin::Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
            buf: &mut tokio::io::ReadBuf<'_>,
        ) -> std::task::Poll<std::io::Result<()>> {
            let remaining = &self.data[self.pos..];
            let n = remaining.len().min(buf.remaining());
            buf.put_slice(&remaining[..n]);
            self.pos += n;
            std::task::Poll::Ready(Ok(()))
        }
    }

    /// Unlike `mock_server` (fixed sequential responses — one connection per list
    /// entry), multipart dispatches several part PUTs concurrently, so this routes
    /// by method+path instead of connection order: `POST .../start` and
    /// `POST .../finish` return canned JSON, `PUT /partN` records the body length
    /// it received and returns a fake ETag.
    #[allow(clippy::type_complexity)]
    fn mock_network_server() -> (
        String,
        Arc<Mutex<Vec<(u32, usize)>>>,
        Arc<Mutex<String>>,
    ) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        let parts: Arc<Mutex<Vec<(u32, usize)>>> = Arc::new(Mutex::new(Vec::new()));
        let start_query: Arc<Mutex<String>> = Arc::new(Mutex::new(String::new()));
        let (parts2, start_query2) = (parts.clone(), start_query.clone());
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let Ok(mut stream) = stream else { continue };
                let (parts, start_query) = (parts2.clone(), start_query2.clone());
                std::thread::spawn(move || handle_network_conn(&mut stream, &parts, &start_query));
            }
        });
        (base, parts, start_query)
    }

    fn handle_network_conn(
        stream: &mut std::net::TcpStream,
        parts: &Arc<Mutex<Vec<(u32, usize)>>>,
        start_query: &Arc<Mutex<String>>,
    ) {
        stream
            .set_read_timeout(Some(std::time::Duration::from_millis(2000)))
            .ok();
        let mut buf = Vec::new();
        let mut chunk = [0u8; 8192];
        let (method, path, body) = loop {
            match stream.read(&mut chunk) {
                Ok(0) => return,
                Ok(n) => {
                    buf.extend_from_slice(&chunk[..n]);
                    let Some(pos) = find_subslice(&buf, b"\r\n\r\n") else {
                        continue;
                    };
                    let header_str = String::from_utf8_lossy(&buf[..pos]).to_string();
                    let mut req_line = header_str.lines().next().unwrap_or("").split_whitespace();
                    let method = req_line.next().unwrap_or("").to_string();
                    let path = req_line.next().unwrap_or("").to_string();
                    let cl: usize = header_str
                        .lines()
                        .find_map(|l| {
                            let lower = l.to_lowercase();
                            lower.strip_prefix("content-length:").map(|v| v.trim().parse().unwrap_or(0))
                        })
                        .unwrap_or(0);
                    while buf.len() < pos + 4 + cl {
                        match stream.read(&mut chunk) {
                            Ok(0) => break,
                            Ok(n) => buf.extend_from_slice(&chunk[..n]),
                            Err(_) => break,
                        }
                    }
                    let body = buf[pos + 4..(pos + 4 + cl).min(buf.len())].to_vec();
                    break (method, path, body);
                }
                Err(_) => return,
            }
        };

        if method == "POST" && path.starts_with("/v2/buckets/") && path.contains("/files/start") {
            if let Some(q) = path.split('?').nth(1) {
                *start_query.lock().unwrap() = q.to_string();
            }
            let base = format!(
                "http://{}",
                stream.local_addr().map(|a| a.to_string()).unwrap_or_default()
            );
            let json = format!(
                r#"{{"uploads":[{{"uuid":"test-uuid","urls":["{base}/part1","{base}/part2"],"UploadId":"UPLOADID"}}]}}"#
            );
            write_response(stream, 200, "OK", "application/json", &json, &[]);
        } else if method == "PUT" && path.starts_with("/part") {
            let n: u32 = path.trim_start_matches("/part").parse().unwrap_or(0);
            parts.lock().unwrap().push((n, body.len()));
            let etag = format!("ETag: \"etag-{n}\"\r\n");
            write_response(stream, 200, "OK", "application/octet-stream", "", &[&etag]);
        } else if method == "POST" && path.contains("/files/finish") {
            write_response(
                stream,
                200,
                "OK",
                "application/json",
                r#"{"id":"finished-id"}"#,
                &[],
            );
        } else {
            write_response(stream, 404, "Not Found", "text/plain", "", &[]);
        }
    }

    fn write_response(
        stream: &mut std::net::TcpStream,
        status: u16,
        reason: &str,
        content_type: &str,
        body: &str,
        extra_headers: &[&str],
    ) {
        let extra: String = extra_headers.concat();
        let resp = format!(
            "HTTP/1.1 {status} {reason}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\n{extra}\r\n{body}",
            body.len()
        );
        let _ = stream.write_all(resp.as_bytes());
        let _ = stream.flush();
    }

    /// Regression test for the fix: `upload_stream_to_network`'s underlying
    /// multipart path used to be file-only (`upload_multipart` took `&Path`).
    /// Feeding it a plain in-memory, non-seekable reader over a body larger than
    /// one 15MB part must still slice it into multiple parts and PUT them
    /// individually, instead of requiring a seekable file source.
    #[tokio::test]
    async fn generic_reader_multipart_splits_into_parts() {
        let _guard = ENV_LOCK.lock().await;
        let (base, parts, start_query) = mock_network_server();
        unsafe { std::env::set_var("NETWORK_URL", &base) };

        let size = PART_SIZE + 5 * 1024 * 1024; // 20MB: 15MB + 5MB => 2 parts
        let data = vec![0xABu8; size];
        let reader = SliceReader { data, pos: 0 };

        let net = NetworkApi::new("bridge-user", "user-id");
        let key = [0u8; 32];
        let iv = vec![0u8; 16];
        let index = vec![0u8; 32];
        let pb = noop_sink();

        let result = upload_multipart(&net, "bucket", size as u64, reader, &key, &iv, &index, &pb)
            .await
            .unwrap();

        unsafe { std::env::remove_var("NETWORK_URL") };

        assert_eq!(result, "finished-id");
        let recorded = parts.lock().unwrap().clone();
        assert_eq!(recorded.len(), 2, "expected 2 parts, got {recorded:?}");
        let total: usize = recorded.iter().map(|(_, len)| *len).sum();
        assert_eq!(total, size);
        assert!(
            start_query.lock().unwrap().contains("multiparts=2"),
            "start-upload query was {:?}",
            start_query.lock().unwrap()
        );
    }

    // ---- Transfer-integrity regression tests -------------------------------
    //
    // A small generic HTTP/1.1 mock (thread per connection, `Connection:
    // close`) whose responses come from a handler closure, so each test can
    // script the bridge (start/finish/info) and the presigned storage URLs
    // (part/shard PUTs and GETs) independently.

    const TEST_MNEMONIC: &str = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
    const TEST_BUCKET: &str = "0123456789abcdef01234567";
    /// Marker standing in for a presigned URL's signature query string.
    const SECRET_QUERY: &str = "X-Amz-Signature=SECRETSIG";

    struct Req {
        method: String,
        /// Path without the query string.
        path: String,
        query: String,
        headers: String,
        body: Vec<u8>,
        base: String,
    }

    struct Resp {
        status: u16,
        headers: Vec<String>,
        body: Vec<u8>,
        delay_ms: u64,
    }

    impl Resp {
        fn new(status: u16, body: impl Into<Vec<u8>>) -> Self {
            Resp { status, headers: Vec::new(), body: body.into(), delay_ms: 0 }
        }
    }

    fn mock_http<F>(handler: F) -> String
    where
        F: Fn(&Req) -> Resp + Send + Sync + 'static,
    {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        let handler = Arc::new(handler);
        let base2 = base.clone();
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let Ok(mut stream) = stream else { continue };
                let (handler, base) = (handler.clone(), base2.clone());
                std::thread::spawn(move || serve_one(&mut stream, &*handler, base));
            }
        });
        base
    }

    fn serve_one(stream: &mut std::net::TcpStream, handler: &dyn Fn(&Req) -> Resp, base: String) {
        stream
            .set_read_timeout(Some(std::time::Duration::from_millis(2000)))
            .ok();
        let mut buf = Vec::new();
        let mut chunk = [0u8; 8192];
        let req = loop {
            match stream.read(&mut chunk) {
                Ok(0) | Err(_) => return,
                Ok(n) => {
                    buf.extend_from_slice(&chunk[..n]);
                    let Some(pos) = find_subslice(&buf, b"\r\n\r\n") else {
                        continue;
                    };
                    let headers = String::from_utf8_lossy(&buf[..pos]).to_string();
                    let mut line = headers.lines().next().unwrap_or("").split_whitespace();
                    let method = line.next().unwrap_or("").to_string();
                    let target = line.next().unwrap_or("").to_string();
                    let (path, query) = match target.split_once('?') {
                        Some((p, q)) => (p.to_string(), q.to_string()),
                        None => (target, String::new()),
                    };
                    let cl: usize = headers
                        .lines()
                        .find_map(|l| {
                            l.to_lowercase()
                                .strip_prefix("content-length:")
                                .map(|v| v.trim().parse().unwrap_or(0))
                        })
                        .unwrap_or(0);
                    while buf.len() < pos + 4 + cl {
                        match stream.read(&mut chunk) {
                            Ok(0) | Err(_) => break,
                            Ok(n) => buf.extend_from_slice(&chunk[..n]),
                        }
                    }
                    let body = buf[pos + 4..(pos + 4 + cl).min(buf.len())].to_vec();
                    break Req { method, path, query, headers, body, base };
                }
            }
        };
        let resp = handler(&req);
        if resp.delay_ms > 0 {
            std::thread::sleep(std::time::Duration::from_millis(resp.delay_ms));
        }
        let mut out = format!(
            "HTTP/1.1 {} X\r\nContent-Length: {}\r\nConnection: close\r\n",
            resp.status,
            resp.body.len()
        )
        .into_bytes();
        for h in &resp.headers {
            out.extend_from_slice(h.as_bytes());
            out.extend_from_slice(b"\r\n");
        }
        out.extend_from_slice(b"\r\n");
        out.extend_from_slice(&resp.body);
        let _ = stream.write_all(&out);
        let _ = stream.flush();
    }

    #[derive(Default)]
    struct UploadLog {
        /// (part number, body length) of every storage PUT that reached the
        /// server; part 0 = the single-part URL.
        puts: Mutex<Vec<(u32, usize)>>,
        finishes: Mutex<usize>,
    }

    /// Bridge + storage mock for uploads. `put` decides each PUT's
    /// `(status, delay_ms)` from its part number.
    fn upload_mock<F>(put: F) -> (String, Arc<UploadLog>)
    where
        F: Fn(u32) -> (u16, u64) + Send + Sync + 'static,
    {
        let log = Arc::new(UploadLog::default());
        let log2 = log.clone();
        let base = mock_http(move |req| {
            if req.method == "POST" && req.path.contains("/files/start") {
                let n: u32 = req
                    .query
                    .strip_prefix("multiparts=")
                    .and_then(|v| v.parse().ok())
                    .unwrap_or(1);
                let urls: Vec<String> = (1..=n)
                    .map(|i| format!("\"{}/part{i}?{SECRET_QUERY}\"", req.base))
                    .collect();
                let json = format!(
                    r#"{{"uploads":[{{"uuid":"test-uuid","url":"{}/part0?{SECRET_QUERY}","urls":[{}],"UploadId":"UPLOADID"}}]}}"#,
                    req.base,
                    urls.join(",")
                );
                Resp::new(200, json)
            } else if req.method == "PUT" && req.path.starts_with("/part") {
                let n: u32 = req.path.trim_start_matches("/part").parse().unwrap_or(0);
                log2.puts.lock().unwrap().push((n, req.body.len()));
                let (status, delay_ms) = put(n);
                let mut r = Resp::new(status, "");
                r.headers.push(format!("ETag: \"etag-{n}\""));
                r.delay_ms = delay_ms;
                r
            } else if req.method == "POST" && req.path.contains("/files/finish") {
                *log2.finishes.lock().unwrap() += 1;
                Resp::new(200, r#"{"id":"finished-id"}"#)
            } else {
                Resp::new(404, "")
            }
        });
        (base, log)
    }

    fn test_key_iv() -> ([u8; 32], Vec<u8>, Vec<u8>) {
        let index = vec![7u8; 32];
        let key = crypto::generate_file_key(TEST_MNEMONIC, TEST_BUCKET, &index).unwrap();
        (key, index[..16].to_vec(), index)
    }

    fn assert_no_secret(err: &anyhow::Error) {
        let text = format!("{err:#} / {err:?}");
        assert!(!text.contains("SECRETSIG"), "error leaks the presigned query: {text}");
    }

    /// Finding: a multipart source that delivers FEWER bytes than declared used
    /// to finish the upload (file entry at the declared size, content short).
    #[tokio::test]
    async fn multipart_short_source_fails_without_finishing() {
        let _guard = ENV_LOCK.lock().await;
        let (base, log) = upload_mock(|_| (200, 0));
        unsafe { std::env::set_var("NETWORK_URL", &base) };
        let net = NetworkApi::new("bridge-user", "user-id");
        unsafe { std::env::remove_var("NETWORK_URL") };
        let (key, iv, index) = test_key_iv();
        let reader = SliceReader { data: vec![1u8; 3500], pos: 0 };
        let res = upload_multipart_sized(&net, "bucket", 5 * 1024, reader, &key, &iv, &index, &noop_sink(), 1024).await;
        let err = res.expect_err("short multipart source must fail");
        assert!(err.to_string().contains("3500"), "{err:#}");
        assert_eq!(*log.finishes.lock().unwrap(), 0, "finish must not be called");
    }

    /// A multipart source LONGER than declared must fail too, without the
    /// excess ever reaching storage.
    #[tokio::test]
    async fn multipart_long_source_fails_without_uploading_excess() {
        let _guard = ENV_LOCK.lock().await;
        let (base, log) = upload_mock(|_| (200, 0));
        unsafe { std::env::set_var("NETWORK_URL", &base) };
        let net = NetworkApi::new("bridge-user", "user-id");
        unsafe { std::env::remove_var("NETWORK_URL") };
        let (key, iv, index) = test_key_iv();
        // 4500 declared => 5 parts of 1024 (last 404); 5000 still fits 5 parts.
        let reader = SliceReader { data: vec![1u8; 5000], pos: 0 };
        let res = upload_multipart_sized(&net, "bucket", 4500, reader, &key, &iv, &index, &noop_sink(), 1024).await;
        assert!(res.is_err(), "long multipart source must fail, got {res:?}");
        assert_eq!(*log.finishes.lock().unwrap(), 0, "finish must not be called");
        let sent: usize = log.puts.lock().unwrap().iter().map(|(_, l)| l).sum();
        assert!(sent <= 4500, "{sent} bytes PUT for a 4500-byte declared size");
    }

    /// The single-part path must reject a short source too (it already did,
    /// via the transport) — and the error must not carry the presigned URL.
    #[tokio::test]
    async fn single_short_source_fails_without_leaking_url() {
        let _guard = ENV_LOCK.lock().await;
        let (base, log) = upload_mock(|_| (200, 0));
        unsafe { std::env::set_var("NETWORK_URL", &base) };
        let net = NetworkApi::new("bridge-user", "user-id");
        unsafe { std::env::remove_var("NETWORK_URL") };
        let (key, iv, index) = test_key_iv();
        let reader = SliceReader { data: vec![1u8; 1000], pos: 0 };
        let res = upload_single(&net, "bucket", 3000, reader, &key, &iv, &index, &noop_sink()).await;
        let err = res.expect_err("short single-part source must fail");
        assert!(err.to_string().contains("ended early: read 1000 of 3000"), "{err:#}");
        assert_no_secret(&err);
        assert_eq!(*log.finishes.lock().unwrap(), 0);
    }

    /// A reader handing out fixed pieces, one per `poll_read`, so a test
    /// controls exactly where read boundaries fall.
    struct PieceReader {
        pieces: Vec<Vec<u8>>,
        i: usize,
    }

    impl AsyncRead for PieceReader {
        fn poll_read(
            mut self: std::pin::Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
            buf: &mut tokio::io::ReadBuf<'_>,
        ) -> std::task::Poll<std::io::Result<()>> {
            if self.i < self.pieces.len() {
                let i = self.i;
                let n = self.pieces[i].len().min(buf.remaining());
                buf.put_slice(&self.pieces[i][..n]);
                self.pieces[i].drain(..n);
                if self.pieces[i].is_empty() {
                    self.i += 1;
                }
            }
            std::task::Poll::Ready(Ok(()))
        }
    }

    /// A single-part source longer than declared must fail, not be truncated —
    /// both when the overrun is inside a read and when it starts exactly on a
    /// read boundary (with `Content-Length: size` the transport stops polling
    /// the body once it has `size` bytes, so the extra read is never made
    /// unless the body probes for it).
    #[tokio::test]
    async fn single_long_source_fails() {
        let _guard = ENV_LOCK.lock().await;
        let shapes: [(&str, Vec<Vec<u8>>); 2] = [
            ("in-chunk", vec![vec![1u8; 5000]]),
            ("on-boundary", vec![vec![1u8; 3000], vec![2u8; 2000]]),
        ];
        for (shape, pieces) in shapes {
            let (base, log) = upload_mock(|_| (200, 0));
            unsafe { std::env::set_var("NETWORK_URL", &base) };
            let net = NetworkApi::new("bridge-user", "user-id");
            unsafe { std::env::remove_var("NETWORK_URL") };
            let (key, iv, index) = test_key_iv();
            let reader = PieceReader { pieces, i: 0 };
            let res = upload_single(&net, "bucket", 3000, reader, &key, &iv, &index, &noop_sink()).await;
            let err = res.expect_err(&format!("{shape}: long single-part source must fail"));
            assert!(err.to_string().contains("larger than its declared size"), "{shape}: {err:#}");
            assert_no_secret(&err);
            assert_eq!(*log.finishes.lock().unwrap(), 0, "{shape}: finish must not be called");
        }
    }

    /// A zero-size upload whose source turns out not to be empty must fail
    /// too, even though an empty body is never polled.
    #[tokio::test]
    async fn single_zero_size_with_data_fails() {
        let _guard = ENV_LOCK.lock().await;
        let (base, log) = upload_mock(|_| (200, 0));
        unsafe { std::env::set_var("NETWORK_URL", &base) };
        let net = NetworkApi::new("bridge-user", "user-id");
        unsafe { std::env::remove_var("NETWORK_URL") };
        let (key, iv, index) = test_key_iv();
        let reader = SliceReader { data: vec![1u8; 10], pos: 0 };
        let res = upload_single(&net, "bucket", 0, reader, &key, &iv, &index, &noop_sink()).await;
        let err = res.expect_err("non-empty source declared empty must fail");
        assert!(err.to_string().contains("larger than its declared size"), "{err:#}");
        assert_eq!(*log.finishes.lock().unwrap(), 0);

        // An exactly-sized source still goes through.
        let reader = SliceReader { data: vec![1u8; 3000], pos: 0 };
        let id = upload_single(&net, "bucket", 3000, reader, &key, &iv, &index, &noop_sink()).await;
        assert_eq!(id.unwrap(), "finished-id");
    }

    /// Bridge mock whose single upload slot points at `storage` (base URL).
    fn bridge_mock_with_storage(storage: String) -> String {
        mock_http(move |req| {
            if req.path.contains("/files/start") {
                Resp::new(
                    200,
                    format!(
                        r#"{{"uploads":[{{"uuid":"u","url":"{storage}/obj?{SECRET_QUERY}","urls":null,"UploadId":null}}]}}"#
                    ),
                )
            } else {
                Resp::new(200, r#"{"id":"x"}"#)
            }
        })
    }

    /// A PUT that fails before reading the whole body (here: connection
    /// refused) is a transport failure, not a short source: the reqwest error
    /// must stay in the chain so callers can classify it as retryable.
    #[tokio::test]
    async fn single_put_connection_refused_keeps_transport_error() {
        let _guard = ENV_LOCK.lock().await;
        // Port 1 on localhost: connection refused.
        let base = bridge_mock_with_storage("http://127.0.0.1:1".to_string());
        unsafe { std::env::set_var("NETWORK_URL", &base) };
        let net = NetworkApi::new("bridge-user", "user-id");
        unsafe { std::env::remove_var("NETWORK_URL") };
        let (key, iv, index) = test_key_iv();
        let reader = SliceReader { data: vec![1u8; 3000], pos: 0 };
        let err = upload_single(&net, "bucket", 3000, reader, &key, &iv, &index, &noop_sink())
            .await
            .unwrap_err();
        assert!(!format!("{err:#}").contains("ended early"), "{err:#}");
        assert!(
            err.chain().any(|e| e.downcast_ref::<reqwest::Error>().is_some()),
            "reqwest error lost: {err:#}"
        );
        assert_no_secret(&err);
    }

    /// Storage answering 403 before reading the body must surface as the
    /// `ApiError` with that status, not as a source-size problem.
    #[tokio::test]
    async fn single_put_early_status_keeps_api_error() {
        let _guard = ENV_LOCK.lock().await;
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let storage = format!("http://{}", listener.local_addr().unwrap());
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let Ok(mut stream) = stream else { continue };
                let mut b = [0u8; 1024];
                let _ = stream.read(&mut b);
                let _ = stream.write_all(
                    b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                );
                let _ = stream.flush();
                // Keep the connection open WITHOUT reading the body (closing
                // with unread data would reset it and lose the response),
                // then drain so the eventual close is clean.
                std::thread::sleep(std::time::Duration::from_millis(1500));
                stream.set_read_timeout(Some(std::time::Duration::from_secs(2))).ok();
                while matches!(stream.read(&mut b), Ok(n) if n > 0) {}
            }
        });
        let base = bridge_mock_with_storage(storage);
        unsafe { std::env::set_var("NETWORK_URL", &base) };
        let net = NetworkApi::new("bridge-user", "user-id");
        unsafe { std::env::remove_var("NETWORK_URL") };
        let (key, iv, index) = test_key_iv();
        // Large enough that the body can't all fit in socket buffers before
        // the 403 arrives.
        let size = 30 * 1024 * 1024usize;
        let reader = SliceReader { data: vec![1u8; size], pos: 0 };
        let err = upload_single(&net, "bucket", size as u64, reader, &key, &iv, &index, &noop_sink())
            .await
            .unwrap_err();
        assert!(!format!("{err:#}").contains("ended early"), "{err:#}");
        let status = err
            .chain()
            .find_map(|e| e.downcast_ref::<crate::error::ApiError>())
            .map(|a| a.status_code());
        assert_eq!(status, Some(403), "{err:#}");
        assert_no_secret(&err);
    }

    /// Finding: after part 1 failed, every remaining part was still read,
    /// encrypted and PUT before the error came back.
    #[tokio::test]
    async fn multipart_stops_after_first_failed_part() {
        let _guard = ENV_LOCK.lock().await;
        let (base, log) = upload_mock(|n| if n == 1 { (500, 0) } else { (200, 300) });
        unsafe { std::env::set_var("NETWORK_URL", &base) };
        let net = NetworkApi::new("bridge-user", "user-id");
        unsafe { std::env::remove_var("NETWORK_URL") };
        let (key, iv, index) = test_key_iv();
        let parts = 100;
        let reader = SliceReader { data: vec![1u8; parts * 1024], pos: 0 };
        let res = upload_multipart_sized(
            &net, "bucket", (parts * 1024) as u64, reader, &key, &iv, &index, &noop_sink(), 1024,
        )
        .await;
        let err = res.expect_err("failed part must fail the upload");
        assert!(err.to_string().contains("uploadPart"), "{err:#}");
        // Let any straggling (aborted) requests land before counting.
        tokio::time::sleep(std::time::Duration::from_millis(500)).await;
        let puts = log.puts.lock().unwrap().len();
        assert!(
            puts <= 2 * UPLOAD_CONCURRENCY,
            "{puts} of {parts} parts were PUT after part 1 failed"
        );
        assert_eq!(*log.finishes.lock().unwrap(), 0);
    }

    /// How the download mock serves a shard body.
    #[derive(Clone, Copy, PartialEq)]
    enum ShardMode {
        Exact,
        /// Drop this many bytes off the end of every shard response.
        Short(usize),
        /// Append this many junk bytes to every shard response.
        Long(usize),
    }

    /// Bridge + storage mock for downloads. `shards` = ciphertext per shard;
    /// `sizes` = the per-shard `size` the info endpoint reports.
    fn download_mock(
        index_hex: &str,
        file_size: u64,
        shards: Vec<Vec<u8>>,
        sizes: Vec<u64>,
        mode: ShardMode,
    ) -> String {
        let index_hex = index_hex.to_string();
        mock_http(move |req| {
            if req.path.ends_with("/info") {
                let list: Vec<String> = sizes
                    .iter()
                    .enumerate()
                    .map(|(i, s)| {
                        format!(
                            r#"{{"index":{i},"url":"{}/shard{i}?{SECRET_QUERY}","size":{s}}}"#,
                            req.base
                        )
                    })
                    .collect();
                let json = format!(
                    r#"{{"index":"{index_hex}","shards":[{}],"version":2,"size":{file_size}}}"#,
                    list.join(",")
                );
                return Resp::new(200, json);
            }
            let Some(i) = req.path.strip_prefix("/shard").and_then(|v| v.parse::<usize>().ok()) else {
                return Resp::new(404, "");
            };
            let data = &shards[i];
            let range = req.headers.lines().find_map(|l| {
                let lower = l.to_lowercase();
                let spec = lower.strip_prefix("range: bytes=")?.to_string();
                let (a, b) = spec.split_once('-')?;
                Some((a.trim().parse::<usize>().ok()?, b.trim().parse::<usize>().ok()?))
            });
            let (status, mut body) = match range {
                Some((a, b)) => (206, data[a..=b.min(data.len() - 1)].to_vec()),
                None => (200, data.clone()),
            };
            match mode {
                ShardMode::Exact => {}
                ShardMode::Short(n) => body.truncate(body.len().saturating_sub(n)),
                ShardMode::Long(n) => body.extend(std::iter::repeat_n(0xEEu8, n)),
            }
            Resp::new(status, body)
        })
    }

    /// Encrypts `plain` the way an upload would and splits the ciphertext at
    /// `cuts`, returning (index_hex, shards).
    fn encrypted_shards(plain: &[u8], cuts: &[usize]) -> (String, Vec<Vec<u8>>) {
        let (key, iv, index) = test_key_iv();
        let mut ct = plain.to_vec();
        Ctr::new(&key, &iv).apply(&mut ct);
        let mut shards = Vec::new();
        let mut prev = 0;
        for &c in cuts.iter().chain(std::iter::once(&ct.len())) {
            shards.push(ct[prev..c].to_vec());
            prev = c;
        }
        (hex::encode(index), shards)
    }

    async fn run_download(base: &str, range: Option<(u64, u64)>) -> (Result<()>, Vec<u8>) {
        unsafe { std::env::set_var("NETWORK_URL", base) };
        let net = NetworkApi::new("bridge-user", "user-id");
        unsafe { std::env::remove_var("NETWORK_URL") };
        let mut out: Vec<u8> = Vec::new();
        let res = download_file_to_writer(&net, TEST_MNEMONIC, TEST_BUCKET, "file", &mut out, range).await;
        (res, out)
    }

    fn plain(n: usize) -> Vec<u8> {
        (0..n).map(|i| (i % 251) as u8).collect()
    }

    #[tokio::test]
    async fn download_exact_body_roundtrips() {
        let _guard = ENV_LOCK.lock().await;
        let p = plain(4096);
        let (idx, shards) = encrypted_shards(&p, &[1500]);
        let base = download_mock(&idx, 4096, shards, vec![1500, 2596], ShardMode::Exact);
        let (res, out) = run_download(&base, None).await;
        res.unwrap();
        assert_eq!(out, p);
        let (res, out) = run_download(&base, Some((1000, 1000))).await;
        res.unwrap();
        assert_eq!(out, &p[1000..2000]);
    }

    /// Finding: a storage body shorter than the shard (200 OK) was accepted.
    #[tokio::test]
    async fn download_short_body_errors() {
        let _guard = ENV_LOCK.lock().await;
        let p = plain(4096);
        let (idx, shards) = encrypted_shards(&p, &[]);
        let base = download_mock(&idx, 4096, shards, vec![4096], ShardMode::Short(3000));
        let (res, _) = run_download(&base, None).await;
        let err = res.expect_err("short shard body must fail");
        assert_no_secret(&err);
    }

    /// Finding: a storage body longer than the shard was written out whole.
    #[tokio::test]
    async fn download_long_body_errors_without_writing_excess() {
        let _guard = ENV_LOCK.lock().await;
        let p = plain(4096);
        let (idx, shards) = encrypted_shards(&p, &[]);
        let base = download_mock(&idx, 4096, shards, vec![4096], ShardMode::Long(100));
        let (res, out) = run_download(&base, None).await;
        assert!(res.is_err(), "long shard body must fail");
        assert!(out.len() <= 4096, "{} bytes written for a 4096-byte file", out.len());
    }

    /// Ranged downloads must be length-checked too.
    #[tokio::test]
    async fn ranged_download_short_body_errors() {
        let _guard = ENV_LOCK.lock().await;
        let p = plain(4096);
        let (idx, shards) = encrypted_shards(&p, &[1500]);
        let base = download_mock(&idx, 4096, shards, vec![1500, 2596], ShardMode::Short(10));
        let (res, _) = run_download(&base, Some((1000, 1000))).await;
        assert!(res.is_err(), "short ranged body must fail");
    }

    /// Shard sizes that don't add up to the file size must not yield a short Ok.
    #[tokio::test]
    async fn download_shard_sizes_short_of_file_size_errors() {
        let _guard = ENV_LOCK.lock().await;
        let p = plain(4096);
        let (idx, shards) = encrypted_shards(&p[..3000], &[1500]);
        let base = download_mock(&idx, 4096, shards, vec![1500, 1500], ShardMode::Exact);
        let (res, _) = run_download(&base, None).await;
        assert!(res.is_err(), "shards covering 3000 of 4096 bytes must fail");
    }

    /// The unknown-shard-size fallback path must reject surplus bytes too.
    #[tokio::test]
    async fn fallback_download_long_body_errors() {
        let _guard = ENV_LOCK.lock().await;
        let p = plain(4096);
        let (idx, shards) = encrypted_shards(&p, &[1500]);
        let base = download_mock(&idx, 4096, shards, vec![0, 0], ShardMode::Long(50));
        let (res, out) = run_download(&base, None).await;
        assert!(res.is_err(), "surplus bytes must fail");
        assert!(out.len() <= 4096);
        let p2 = plain(4096);
        let (idx2, shards2) = encrypted_shards(&p2, &[1500]);
        let base2 = download_mock(&idx2, 4096, shards2, vec![0, 0], ShardMode::Exact);
        let (res, out) = run_download(&base2, None).await;
        res.unwrap();
        assert_eq!(out, p2);
    }

    /// Finding: an `index` decoding to < 16 bytes panicked (`index[0..16]`).
    #[tokio::test]
    async fn download_short_or_bad_index_errors_instead_of_panicking() {
        let _guard = ENV_LOCK.lock().await;
        for idx in ["abcd", "", "zz"] {
            let base = download_mock(idx, 10, vec![vec![0u8; 10]], vec![10], ShardMode::Exact);
            let (res, _) = run_download(&base, None).await;
            assert!(res.is_err(), "index {idx:?} must be rejected");
        }
    }

    /// Finding: errors from presigned storage URLs carried the full URL,
    /// signature query string included.
    #[tokio::test]
    async fn storage_errors_do_not_leak_presigned_query() {
        // `NetworkApi::new` reads `NETWORK_URL`, which neighbouring tests set.
        let _guard = ENV_LOCK.lock().await;
        // Port 1 on localhost: connection refused, so reqwest's error carries the URL.
        let url = format!("http://127.0.0.1:1/bucket/object?{SECRET_QUERY}");
        let net = NetworkApi::new("bridge-user", "user-id");
        let e = net.put_part(&url, vec![1, 2, 3]).await.unwrap_err();
        assert_no_secret(&e);
        assert!(format!("{e:#}").contains("/bucket/object"), "{e:#}");
        let body = futures_util::stream::iter(vec![Ok::<Bytes, std::io::Error>(Bytes::from_static(b"abc"))]);
        assert_no_secret(&net.put_stream(&url, 3, body).await.unwrap_err());
        assert_no_secret(&net.download_shard_stream(&url).await.unwrap_err());
        assert_no_secret(&net.download_shard_range_stream(&url, 0, 1).await.unwrap_err());
    }
}
