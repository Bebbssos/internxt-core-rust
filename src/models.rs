use serde::{Deserialize, Serialize};

/// Deserializer for `#[serde(default)]` fields that also reads an explicit
/// `null` as the default. Plain `default` only covers an *absent* key, and the
/// server sends `null` for several of these depending on plan and item age;
/// one such item would otherwise fail a whole listing.
fn null_default<'de, D, T>(d: D) -> Result<T, D::Error>
where
    D: serde::Deserializer<'de>,
    T: Deserialize<'de> + Default,
{
    Ok(Option::<T>::deserialize(d)?.unwrap_or_default())
}

/// Persisted credentials (our own format; stored AES-encrypted like the node CLI).
#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct Credentials {
    /// JWT used as Bearer for the drive API (the node CLI's `newToken`).
    pub token: String,
    pub user: UserInfo,
    /// Active workspace context (set by `workspaces use`), if any. When present,
    /// all drive/network operations are scoped to this workspace.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub workspace: Option<WorkspaceContext>,
}

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct UserInfo {
    pub email: String,
    /// Plain (decrypted) mnemonic.
    pub mnemonic: String,
    pub bucket: String,
    pub bridge_user: String,
    pub user_id: String,
    pub root_folder_id: String,
    /// Decrypted ecc (OpenPGP) private key, base64(armored). Needed to decrypt
    /// workspace mnemonics. Optional: only present for key-aware logins.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ecc_private_key: Option<String>,
    /// Decrypted kyber private key, base64(raw). Optional (hybrid workspaces only).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kyber_private_key: Option<String>,
}

/// Persisted active-workspace context. Mirrors the node CLI's stored `workspace`
/// (credentials + decrypted workspace mnemonic).
#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct WorkspaceContext {
    /// Workspace uuid (used in `/workspaces/{id}/...` routes and the web link).
    pub id: String,
    pub name: String,
    /// `x-internxt-workspace` header value (WorkspaceCredentialsDetails.tokenHeader).
    pub token: String,
    pub bucket: String,
    /// Network (bridge) basic-auth user/pass for workspace transfers.
    pub network_user: String,
    pub network_pass: String,
    /// Decrypted workspace mnemonic (WorkspaceUser.key after hybrid decrypt).
    pub mnemonic: String,
    /// Workspace root folder uuid (default browse/upload target).
    pub root_folder_id: String,
}

impl Credentials {
    /// Network basic-auth user: workspace network user when a workspace is active,
    /// else the personal bridge user.
    pub fn net_user(&self) -> &str {
        match &self.workspace {
            Some(w) => &w.network_user,
            None => &self.user.bridge_user,
        }
    }

    /// Network basic-auth password source (sha256'd downstream): workspace network
    /// pass when active, else the personal userId.
    pub fn net_pass(&self) -> &str {
        match &self.workspace {
            Some(w) => &w.network_pass,
            None => &self.user.user_id,
        }
    }

    /// Active bucket: workspace bucket when active, else personal bucket.
    pub fn bucket(&self) -> &str {
        match &self.workspace {
            Some(w) => &w.bucket,
            None => &self.user.bucket,
        }
    }

    /// Active mnemonic for file-key derivation: workspace mnemonic when active.
    pub fn mnemonic(&self) -> &str {
        match &self.workspace {
            Some(w) => &w.mnemonic,
            None => &self.user.mnemonic,
        }
    }

    /// Default root folder: workspace root when active, else personal root.
    pub fn root_folder(&self) -> &str {
        match &self.workspace {
            Some(w) => &w.root_folder_id,
            None => &self.user.root_folder_id,
        }
    }

    /// Active workspace uuid, if any.
    pub fn workspace_id(&self) -> Option<&str> {
        self.workspace.as_ref().map(|w| w.id.as_str())
    }
}

/// Space usage breakdown (`GET /users/usage`). Bytes.
#[derive(Deserialize, Debug, Clone, Default)]
pub struct SpaceUsage {
    #[serde(default, deserialize_with = "null_default")]
    pub drive: u64,
    #[serde(default, deserialize_with = "null_default")]
    pub backups: u64,
    #[serde(default, deserialize_with = "null_default")]
    pub total: u64,
}

// ---- Network (bridge) DTOs ----

#[derive(Deserialize, Debug)]
pub struct StartUploadResponse {
    pub uploads: Vec<UploadSlot>,
}

#[derive(Deserialize, Debug)]
pub struct UploadSlot {
    pub uuid: String,
    #[serde(default)]
    pub url: Option<String>,
    #[serde(default)]
    pub urls: Option<Vec<String>>,
    #[serde(rename = "UploadId", default)]
    pub upload_id: Option<String>,
}

#[derive(Deserialize, Debug)]
pub struct FinishUploadResponse {
    pub id: String,
}

#[derive(Deserialize, Debug)]
pub struct DownloadLinksResponse {
    pub index: String,
    pub shards: Vec<DownloadShard>,
    #[serde(default)]
    pub version: Option<u32>,
    pub size: u64,
}

#[derive(Deserialize, Debug, Clone)]
pub struct DownloadShard {
    pub index: i64,
    pub url: String,
    /// Ciphertext byte length of this shard. Shards concatenate (ordered by
    /// `index`) into one continuous CTR stream, so this lets a range request
    /// skip whole shards and byte-range the boundary ones.
    #[serde(default, deserialize_with = "null_default")]
    pub size: u64,
}

// ---- Drive DTOs ----

#[derive(Deserialize, Debug, Clone)]
pub struct DriveFileData {
    pub uuid: String,
    #[serde(default, deserialize_with = "null_default")]
    pub bucket: String,
    #[serde(rename = "fileId", default)]
    pub file_id: Option<String>,
    #[serde(default)]
    pub size: SizeField,
    #[serde(rename = "plainName", default)]
    pub plain_name: Option<String>,
    #[serde(default)]
    pub name: Option<String>,
    #[serde(rename = "type", default)]
    pub file_type: Option<String>,
    /// Whether the caller has this file marked as a favorite. Added to the
    /// backend DTOs alongside the favorites API (og sdk 1.20.x); absent from
    /// older responses, where it decodes as `false`.
    #[serde(rename = "isFavorite", default, deserialize_with = "null_default")]
    pub is_favorite: bool,
    /// Uuid of the folder the file sits in. Present on the reads that return a
    /// file from outside a folder listing (`/files/recents`, `/files/meta`),
    /// which is what makes it possible to say *where* such a file lives.
    #[serde(rename = "folderUuid", default)]
    pub folder_uuid: Option<String>,
    /// The file's own modification time (client-supplied, preserved across
    /// upload and replace) — not the record's. This is the timestamp change
    /// detection compares against; prefer [`Self::modified_at`], which falls
    /// back to `updated_at` when a response omits it.
    #[serde(rename = "modificationTime", default)]
    pub modification_time: Option<String>,
    /// The file's own creation time, as opposed to when the record was written.
    #[serde(rename = "creationTime", default)]
    pub creation_time: Option<String>,
    /// When the *record* was created server-side.
    #[serde(rename = "createdAt", default)]
    pub created_at: Option<String>,
    /// When the *record* last changed server-side (a rename or a move bumps
    /// this without touching [`Self::modification_time`]).
    #[serde(rename = "updatedAt", default)]
    pub updated_at: Option<String>,
    /// Lifecycle state: `EXISTS`, `TRASHED` or `DELETED`. Some responses omit
    /// it — see [`Self::is_live`] for the reading that treats an absent status
    /// the way the folder listings do.
    #[serde(default)]
    pub status: Option<String>,
    /// Thumbnails registered for this file. The folder listing, the folder tree
    /// and `/files/recents` carry them; `/files/{uuid}/meta` omits the key
    /// entirely, so an empty vec means "not reported here", not "none exist".
    #[serde(default, deserialize_with = "null_default")]
    pub thumbnails: Vec<ThumbnailMeta>,
    /// The parent folder, inlined. Only `/files/recents` populates it — the
    /// folder listing, `/files/{uuid}/meta` and the folder tree all send the
    /// key as `null` and offer [`Self::folder_uuid`] instead.
    #[serde(default)]
    pub folder: Option<FileParentFolder>,
}

impl DriveFileData {
    /// The file's modification time, falling back to the record's `updatedAt`
    /// when the response omits it.
    ///
    /// Change detection wants this rather than either field alone:
    /// `modificationTime` is the client-supplied one that survives an upload,
    /// but not every read returns it.
    pub fn modified_at(&self) -> Option<&str> {
        self.modification_time
            .as_deref()
            .or(self.updated_at.as_deref())
    }

    /// Whether the file counts as present: `status` is `EXISTS`, empty or
    /// absent.
    ///
    /// Absent reads as live because the responses that omit `status` only ever
    /// carry live items — the same rule the folder listings apply.
    pub fn is_live(&self) -> bool {
        !matches!(self.status.as_deref(), Some(s) if !s.is_empty() && s != "EXISTS")
    }

    /// Full filename: `plainName` plus the `type` extension when there is one.
    pub fn full_name(&self) -> Option<String> {
        let plain = self.plain_name.as_deref().or(self.name.as_deref())?;
        match self.file_type.as_deref() {
            Some(t) if !t.is_empty() => Some(format!("{plain}.{t}")),
            _ => Some(plain.to_string()),
        }
    }
}

/// The parent folder as `/files/recents` inlines it under `folder`. Only the
/// identifying fields are typed — the rest of that object repeats what a folder
/// read already returns.
#[derive(Deserialize, Debug, Clone)]
pub struct FileParentFolder {
    #[serde(default)]
    pub uuid: Option<String>,
    #[serde(rename = "plainName", default)]
    pub plain_name: Option<String>,
    /// Encrypted name; `plain_name` is the readable one.
    #[serde(default)]
    pub name: Option<String>,
    #[serde(rename = "parentUuid", default)]
    pub parent_uuid: Option<String>,
    #[serde(default)]
    pub status: Option<String>,
}

/// A thumbnail as returned inside a folder-content file listing (`files[].thumbnails[]`;
/// the `/meta` endpoint omits it). Enough to download it (bucket + network file id)
/// and describe it.
///
/// The old offset listing (`/folders/content/{uuid}/files`) answers in snake_case
/// (`bucket_id`, `max_width`, ...); the cursor listing (`/folders/v2/content/...`,
/// `ThumbnailDto`) answers in camelCase (`bucketId`, `maxWidth`, ...). Both are
/// accepted, even together in one object (camelCase wins); a plain serde
/// `alias` would reject that as a duplicate field and fail the whole listing.
#[derive(Deserialize, Debug, Clone)]
#[serde(from = "RawThumbnailMeta")]
pub struct ThumbnailMeta {
    pub id: u64,
    pub bucket_id: String,
    pub bucket_file: String,
    pub thumbnail_type: String,
    pub size: SizeField,
    pub max_width: u32,
    pub max_height: u32,
}

#[derive(Deserialize)]
struct RawThumbnailMeta {
    #[serde(default, deserialize_with = "null_default")]
    id: u64,
    #[serde(rename = "bucketId", default)]
    bucket_id_camel: Option<String>,
    #[serde(rename = "bucket_id", default)]
    bucket_id_snake: Option<String>,
    #[serde(rename = "bucketFile", default)]
    bucket_file_camel: Option<String>,
    #[serde(rename = "bucket_file", default)]
    bucket_file_snake: Option<String>,
    #[serde(rename = "type", default, deserialize_with = "null_default")]
    thumbnail_type: String,
    #[serde(default)]
    size: SizeField,
    #[serde(rename = "maxWidth", default)]
    max_width_camel: Option<u32>,
    #[serde(rename = "max_width", default)]
    max_width_snake: Option<u32>,
    #[serde(rename = "maxHeight", default)]
    max_height_camel: Option<u32>,
    #[serde(rename = "max_height", default)]
    max_height_snake: Option<u32>,
}

impl From<RawThumbnailMeta> for ThumbnailMeta {
    fn from(r: RawThumbnailMeta) -> Self {
        ThumbnailMeta {
            id: r.id,
            bucket_id: r.bucket_id_camel.or(r.bucket_id_snake).unwrap_or_default(),
            bucket_file: r.bucket_file_camel.or(r.bucket_file_snake).unwrap_or_default(),
            thumbnail_type: r.thumbnail_type,
            size: r.size,
            max_width: r.max_width_camel.or(r.max_width_snake).unwrap_or_default(),
            max_height: r.max_height_camel.or(r.max_height_snake).unwrap_or_default(),
        }
    }
}

/// Response of `POST /files/thumbnail` (og `Thumbnail`). We only need it to
/// deserialize successfully; the useful bits are the network `bucket_file` and id.
#[derive(Deserialize, Debug)]
pub struct Thumbnail {
    #[serde(default, deserialize_with = "null_default")]
    pub id: u64,
    #[serde(rename = "file_id", default, deserialize_with = "null_default")]
    pub file_id: u64,
    #[serde(rename = "bucket_file", default, deserialize_with = "null_default")]
    pub bucket_file: String,
    #[serde(rename = "type", default, deserialize_with = "null_default")]
    pub thumbnail_type: String,
    #[serde(default)]
    pub size: SizeField,
}

/// Size comes back as a number or a numeric string depending on endpoint.
#[derive(Debug, Default, Clone)]
pub struct SizeField(pub u64);

impl<'de> Deserialize<'de> for SizeField {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        use serde::de::Error;
        let v = serde_json::Value::deserialize(d)?;
        let n = match v {
            serde_json::Value::Number(n) => n.as_u64().unwrap_or(0),
            serde_json::Value::String(s) => s.parse().map_err(D::Error::custom)?,
            serde_json::Value::Null => 0,
            _ => return Err(D::Error::custom("invalid size")),
        };
        Ok(SizeField(n))
    }
}

/// Folder metadata as returned by `GET /folders/meta?path=...`
/// (og `storageClient.getFolderByPath`).
///
/// This endpoint answers in **snake_case** (`plain_name`, `parent_uuid`, ...),
/// unlike `/folders/{uuid}/meta` and every other folder route, which use
/// camelCase — so it needs its own struct rather than reusing the folder value
/// shape. The asymmetry is real, not a guess: confirmed against the live API,
/// where the sibling `GET /files/meta?path=` *does* answer in camelCase and
/// deserializes straight into [`DriveFileData`].
#[derive(Deserialize, Debug, Clone)]
pub struct FolderPathMeta {
    pub uuid: String,
    #[serde(default, deserialize_with = "null_default")]
    pub id: u64,
    #[serde(default)]
    pub plain_name: Option<String>,
    /// Encrypted name (the on-wire `name`); `plain_name` is the readable one.
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub parent_id: Option<u64>,
    #[serde(default)]
    pub parent_uuid: Option<String>,
    #[serde(default)]
    pub bucket: Option<String>,
    /// `EXISTS` / `TRASHED` / `DELETED`. The authoritative liveness field: og
    /// stopped reading `deleted`/`removed`, which the API is deprecating.
    #[serde(default)]
    pub status: Option<String>,
    /// Deprecated upstream; only consulted when `status` is absent.
    #[serde(default, deserialize_with = "null_default")]
    pub deleted: bool,
    /// Deprecated upstream; only consulted when `status` is absent.
    #[serde(default, deserialize_with = "null_default")]
    pub removed: bool,
    #[serde(default)]
    pub created_at: Option<String>,
    #[serde(default)]
    pub updated_at: Option<String>,
    #[serde(default)]
    pub creation_time: Option<String>,
    #[serde(default)]
    pub modification_time: Option<String>,
}

impl FolderPathMeta {
    /// Whether the folder still exists (not trashed/deleted). Uses `status`
    /// when the API sent one (og `DriveUtils.driveFolderMetaToItem`), falling
    /// back to the deprecated `deleted`/`removed` flags otherwise.
    pub fn is_live(&self) -> bool {
        match self.status.as_deref() {
            Some(s) if !s.is_empty() => s == "EXISTS",
            _ => !(self.deleted || self.removed),
        }
    }
}

/// Another user's public keys (`GET /users/public-key/{email}`).
///
/// Needed to encrypt something *to* that user — the sharing-invite flow wraps
/// the item key to the recipient's key. Two are returned: the OpenPGP `ecc` key
/// every account has, and the post-quantum `kyber` key that hybrid accounts add.
#[derive(Deserialize, Debug, Clone, Default)]
pub struct UserPublicKeys {
    /// base64 of the armored OpenPGP public key.
    #[serde(default)]
    pub ecc: Option<String>,
    /// base64 of the raw Kyber public key. Absent for ecc-only accounts.
    #[serde(default)]
    pub kyber: Option<String>,
}

/// Response of `GET /users/public-key/{email}`.
#[derive(Deserialize, Debug, Clone, Default)]
pub struct UserPublicKeyResponse {
    /// The ecc key repeated at the top level, for older clients that predate
    /// the hybrid `keys` object. Same value as `keys.ecc`.
    #[serde(rename = "publicKey", default)]
    pub public_key: Option<String>,
    #[serde(default, deserialize_with = "null_default")]
    pub keys: UserPublicKeys,
}

/// Per-plan versioning limits, nested inside [`FileLimits`].
#[derive(Serialize, Deserialize, Debug, Clone, Default)]
pub struct VersioningLimits {
    /// Whether the plan may keep file versions at all.
    ///
    /// Note this reports the *plan's* entitlement. On the account this was
    /// verified against it read `true` while no version was ever actually
    /// minted — see [`crate::api::DriveApi::get_file_versions`].
    #[serde(default, deserialize_with = "null_default")]
    pub enabled: bool,
    /// Largest file, in bytes, eligible to be versioned.
    #[serde(rename = "maxFileSize", default, deserialize_with = "null_default")]
    pub max_file_size: u64,
    /// How long a version is kept before the retention policy drops it.
    #[serde(rename = "retentionDays", default, deserialize_with = "null_default")]
    pub retention_days: u32,
    /// How many versions are kept per file.
    #[serde(rename = "maxVersions", default, deserialize_with = "null_default")]
    pub max_versions: u32,
}

/// Response of `GET /files/limits` (og `storageClient.getFileVersionLimits`).
#[derive(Serialize, Deserialize, Debug, Clone, Default)]
pub struct FileLimits {
    #[serde(default, deserialize_with = "null_default")]
    pub versioning: VersioningLimits,
    /// Largest single upload the plan allows, in bytes. `None` when the plan
    /// sets no per-file cap (field null or absent).
    #[serde(rename = "maxUploadFileSize", default)]
    pub max_upload_file_size: Option<u64>,
    /// Whether the account may use Internxt Photos. Undocumented when this was
    /// first observed in the live response; og's OpenAPI schema declares it as
    /// a required `boolean` since sdk 1.20.x. Still decoded leniently, so a
    /// `false` from an older backend means "unknown or no", not proof the
    /// feature is off.
    #[serde(rename = "photosAccess", default, deserialize_with = "null_default")]
    pub photos_access: bool,
}

/// One historical version of a file (`GET /files/{uuid}/versions`).
///
/// Versions are minted server-side — no client in og creates one explicitly,
/// and drive-web presents them as "autosave versions". See
/// [`crate::api::DriveApi::get_file_versions`] for what that means in practice.
#[derive(Deserialize, Debug, Clone)]
pub struct FileVersion {
    /// Version id — the `{versionId}` of the delete/restore routes.
    pub id: String,
    /// Owning file's numeric id. Nullable in the schema.
    #[serde(rename = "fileId", default)]
    pub file_id: Option<String>,
    /// Network (bridge) object holding this version's bytes. Downloading a
    /// version is an ordinary download of this id from the file's bucket —
    /// there is no version-specific download route.
    #[serde(rename = "networkFileId", default, deserialize_with = "null_default")]
    pub network_file_id: String,
    #[serde(default)]
    pub size: SizeField,
    /// `EXISTS` or `DELETED`.
    #[serde(default)]
    pub status: Option<String>,
    /// When the file was last modified *before* this version was created.
    #[serde(rename = "modificationTime", default)]
    pub modification_time: Option<String>,
    #[serde(rename = "createdAt", default)]
    pub created_at: Option<String>,
    #[serde(rename = "updatedAt", default)]
    pub updated_at: Option<String>,
    /// When the retention policy drops this version.
    #[serde(rename = "expiresAt", default)]
    pub expires_at: Option<String>,
}

/// Aggregate counts for a folder subtree (`GET /folders/{uuid}/stats`).
///
/// The two `*_exact` flags matter: for large folders the backend answers with
/// an estimate and clears them. Observed exact on a 31-file folder and
/// **inexact on a ~1000-file one**, so never present these as precise without
/// checking the flag.
#[derive(Deserialize, Debug, Clone, Default)]
pub struct FolderStats {
    #[serde(rename = "fileCount", default, deserialize_with = "null_default")]
    pub file_count: u64,
    #[serde(rename = "totalSize", default, deserialize_with = "null_default")]
    pub total_size: u64,
    #[serde(rename = "isFileCountExact", default, deserialize_with = "null_default")]
    pub is_file_count_exact: bool,
    #[serde(rename = "isTotalSizeExact", default, deserialize_with = "null_default")]
    pub is_total_size_exact: bool,
}

/// One node of `GET /folders/{uuid}/tree` — a folder with its files and,
/// recursively, its subfolders. The whole subtree arrives in a single request.
#[deprecated(
    note = "`GET /folders/{uuid}/tree` answers HTTP 410 ENDPOINT_DEPRECATED; walk the folder with the paginated listings instead"
)]
#[derive(Deserialize, Debug, Clone)]
pub struct FolderTree {
    pub uuid: String,
    #[serde(default, deserialize_with = "null_default")]
    pub id: u64,
    #[serde(rename = "plainName", default)]
    pub plain_name: Option<String>,
    /// Encrypted name; `plain_name` is the readable one.
    #[serde(default)]
    pub name: Option<String>,
    #[serde(rename = "parentUuid", default)]
    pub parent_uuid: Option<String>,
    #[serde(rename = "parentId", default)]
    pub parent_id: Option<u64>,
    #[serde(default)]
    pub status: Option<String>,
    /// Files directly in this folder.
    #[serde(default, deserialize_with = "null_default")]
    pub files: Vec<DriveFileData>,
    /// Subfolders, each a full subtree of its own.
    #[serde(default, deserialize_with = "null_default")]
    pub children: Vec<FolderTree>,
}

#[allow(deprecated)]
impl FolderTree {
    /// Total number of files in this subtree, including every descendant.
    #[deprecated(
        note = "`FolderTree` comes from an endpoint that answers HTTP 410"
    )]
    pub fn total_files(&self) -> usize {
        #[allow(deprecated)]
        let below = self.children.iter().map(|c| c.total_files()).sum::<usize>();
        self.files.len() + below
    }

    /// Total number of folders below this node.
    pub fn total_folders(&self) -> usize {
        self.children.len() + self.children.iter().map(|c| c.total_folders()).sum::<usize>()
    }
}

/// One hit from the fuzzy global search (`POST /fuzzy/{search}`, og
/// `storageClient.getGlobalSearchItems`).
///
/// `item_type` is `"file"` or `"folder"` and `item_id` is that item's uuid —
/// the handle to follow up with [`crate::api::DriveApi::get_file_meta`] or
/// `get_folder_meta`. The search index carries only enough of the record to
/// rank and label a hit, so `item` (the partial record: bucket, fileId, size,
/// type) is kept as raw JSON and may be absent entirely.
#[derive(Deserialize, Debug, Clone)]
pub struct SearchResult {
    pub id: String,
    #[serde(rename = "itemId")]
    pub item_id: String,
    /// `"file"` or `"folder"`.
    #[serde(rename = "itemType")]
    pub item_type: String,
    /// Plain (decrypted) item name, as indexed.
    pub name: String,
    /// Postgres full-text rank. Null for a hit found only by trigram
    /// similarity, so this is an `Option`, unlike og's type.
    #[serde(default)]
    pub rank: Option<f64>,
    /// Trigram similarity of `name` against the query, 0.0..=1.0.
    #[serde(default, deserialize_with = "null_default")]
    pub similarity: f64,
    /// The partial item record the backend attaches to a hit, when it does.
    #[serde(default)]
    pub item: Option<serde_json::Value>,
}

/// Optional filters for [`crate::api::DriveApi::global_search`], sent as the
/// JSON body of `POST /fuzzy/{search}`.
///
/// og moved this endpoint from `GET .../fuzzy/{search}?offset=N` to a POST with
/// this body in sdk 1.20.x, which is also where the filters below appeared.
/// Every field is optional and they combine with AND (within `types`, the
/// extensions combine with OR).
#[derive(Serialize, Debug, Clone, Default)]
pub struct SearchFilters {
    /// Pagination offset. The page size is the backend's, not ours to set.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub offset: Option<u32>,
    /// File extensions without the dot (`["jpg", "pdf"]`), plus the reserved
    /// value `"folder"` to include folders in the results.
    #[serde(rename = "type", skip_serializing_if = "Vec::is_empty")]
    pub types: Vec<String>,
    /// Smallest file size to return, in bytes. Excludes folders when set.
    #[serde(rename = "minSize", skip_serializing_if = "Option::is_none")]
    pub min_size: Option<u64>,
    /// Largest file size to return, in bytes. Excludes folders when set.
    #[serde(rename = "maxSize", skip_serializing_if = "Option::is_none")]
    pub max_size: Option<u64>,
    /// ISO 8601 timestamp; only items modified after it are returned.
    #[serde(rename = "modifiedAfter", skip_serializing_if = "Option::is_none")]
    pub modified_after: Option<String>,
    /// ISO 8601 timestamp; only items modified before it are returned.
    #[serde(rename = "modifiedBefore", skip_serializing_if = "Option::is_none")]
    pub modified_before: Option<String>,
}

/// A role a shared item's recipient can hold (`GET /sharings/roles`).
/// Observed live: `EDITOR`, `READER`, `TEAM_MANAGER`.
#[derive(Deserialize, Debug, Clone)]
pub struct SharingRole {
    pub id: String,
    /// Uppercase role name, e.g. `READER`.
    pub name: String,
    #[serde(rename = "createdAt", default)]
    pub created_at: Option<String>,
    #[serde(rename = "updatedAt", default)]
    pub updated_at: Option<String>,
}

#[cfg(test)]
mod tests {
    #[test]
    fn folder_path_meta_liveness_prefers_status() {
        let parse = |j: &str| serde_json::from_str::<super::FolderPathMeta>(j).unwrap();
        assert!(parse(r#"{"uuid":"a","status":"EXISTS","deleted":true}"#).is_live());
        assert!(!parse(r#"{"uuid":"a","status":"TRASHED"}"#).is_live());
        assert!(!parse(r#"{"uuid":"a","removed":true}"#).is_live());
        assert!(parse(r#"{"uuid":"a"}"#).is_live());
    }

    #[test]
    fn thumbnail_meta_accepts_snake_and_camel_case() {
        let snake: super::ThumbnailMeta = serde_json::from_str(
            r#"{"id":1,"bucket_id":"b","bucket_file":"f","type":"png","size":10,"max_width":300,"max_height":200}"#,
        )
        .unwrap();
        let camel: super::ThumbnailMeta = serde_json::from_str(
            r#"{"id":1,"fileId":0,"fileUuid":"u","bucketId":"b","bucketFile":"f","type":"png","size":10,"maxWidth":300,"maxHeight":200}"#,
        )
        .unwrap();
        let both: super::ThumbnailMeta = serde_json::from_str(
            r#"{"bucket_id":"b","bucketId":"b","bucket_file":"f","bucketFile":"f","max_width":300,"maxWidth":300,"maxHeight":200}"#,
        )
        .unwrap();
        for t in [snake, camel, both] {
            assert_eq!((t.bucket_id.as_str(), t.bucket_file.as_str()), ("b", "f"));
            assert_eq!((t.max_width, t.max_height), (300, 200));
        }
    }

    #[test]
    fn v2_file_dto_parses_with_camel_case_thumbnails() {
        let f: super::DriveFileData = serde_json::from_str(
            r#"{"uuid":"u","plainName":"p","type":"png","size":"10","status":"EXISTS","thumbnails":[{"id":1,"fileId":0,"fileUuid":"u","type":"png","size":5,"bucketId":"b","bucketFile":"f","maxWidth":300,"maxHeight":300}]}"#,
        )
        .unwrap();
        assert_eq!(f.thumbnails.len(), 1);
        assert_eq!(f.thumbnails[0].bucket_file, "f");
    }

    use super::*;
    use serde_json::json;

    /// The shape `/files/recents` answers with — the only read that inlines the
    /// parent folder. Field names and nesting are taken from a live response.
    #[test]
    fn drive_file_data_decodes_a_recents_record() {
        let f: DriveFileData = serde_json::from_value(json!({
            "uuid": "file-uuid",
            "fileId": "network-file-id",
            "bucket": "bucket-id",
            "plainName": "notes",
            "type": "txt",
            "size": "1234",
            "folderUuid": "parent-uuid",
            "creationTime": "2026-01-02T03:04:05.000Z",
            "modificationTime": "2026-02-03T04:05:06.000Z",
            "createdAt": "2026-01-02T03:04:05.678Z",
            "updatedAt": "2026-02-03T04:05:06.789Z",
            "status": "EXISTS",
            "folder": {
                "uuid": "parent-uuid",
                "plainName": "Documents",
                "parentUuid": "grandparent-uuid",
                "status": "EXISTS",
                // Fields we deliberately don't type must not break decoding.
                "userId": 42,
                "encryptVersion": "03-aes"
            }
        }))
        .unwrap();

        assert_eq!(f.size.0, 1234);
        assert_eq!(f.folder_uuid.as_deref(), Some("parent-uuid"));
        assert_eq!(f.modified_at(), Some("2026-02-03T04:05:06.000Z"));
        assert_eq!(f.full_name().as_deref(), Some("notes.txt"));
        assert!(f.is_live());
        let parent = f.folder.expect("recents inlines the parent folder");
        assert_eq!(parent.plain_name.as_deref(), Some("Documents"));
    }

    /// Every added field is optional: the older, narrower shape still decodes.
    #[test]
    fn drive_file_data_decodes_a_record_without_any_of_the_new_fields() {
        let f: DriveFileData = serde_json::from_value(json!({
            "uuid": "file-uuid",
            "plainName": "archive",
            "type": "",
            "size": 0
        }))
        .unwrap();

        assert!(f.modification_time.is_none());
        assert!(f.folder.is_none());
        assert!(f.thumbnails.is_empty());
        assert_eq!(f.modified_at(), None);
        // An empty `type` must not produce a trailing dot.
        assert_eq!(f.full_name().as_deref(), Some("archive"));
        // No status at all reads as live, like the folder listings treat it.
        assert!(f.is_live());
    }

    #[test]
    fn modified_at_falls_back_to_updated_at_and_status_gates_liveness() {
        let no_mtime: DriveFileData = serde_json::from_value(json!({
            "uuid": "u",
            "updatedAt": "2026-02-03T04:05:06.789Z",
            "status": "TRASHED"
        }))
        .unwrap();
        assert_eq!(no_mtime.modified_at(), Some("2026-02-03T04:05:06.789Z"));
        assert!(!no_mtime.is_live());

        let deleted: DriveFileData =
            serde_json::from_value(json!({ "uuid": "u", "status": "DELETED" })).unwrap();
        assert!(!deleted.is_live());

        let blank: DriveFileData =
            serde_json::from_value(json!({ "uuid": "u", "status": "" })).unwrap();
        assert!(blank.is_live());
    }

    /// The server sends an explicit `null` for several defaulted fields
    /// depending on plan and item age. Each must decode to its default, not
    /// fail the record (and with it the whole listing it sits in).
    #[test]
    #[allow(deprecated)]
    fn explicit_null_decodes_to_the_default_for_every_defaulted_field() {
        fn ok<T: serde::de::DeserializeOwned>(what: &str, v: serde_json::Value) -> T {
            serde_json::from_value(v.clone()).unwrap_or_else(|e| panic!("{what}: {e} in {v}"))
        }
        let u: SpaceUsage = ok("SpaceUsage", json!({"drive": null, "backups": null, "total": null}));
        assert_eq!((u.drive, u.backups, u.total), (0, 0, 0));
        let s: DownloadShard = ok("DownloadShard", json!({"index": 0, "url": "u", "size": null}));
        assert_eq!(s.size, 0);
        let thumb = json!({"id": null, "type": null, "size": null, "bucketId": null,
            "bucketFile": null, "maxWidth": null, "maxHeight": null});
        let t: ThumbnailMeta = ok("ThumbnailMeta", thumb.clone());
        assert_eq!((t.id, t.thumbnail_type.as_str()), (0, ""));
        let f: DriveFileData = ok("DriveFileData", json!({"uuid": "u", "bucket": null, "fileId": null,
            "size": null, "isFavorite": null, "thumbnails": null, "folder": null, "status": null}));
        assert!(f.bucket.is_empty() && !f.is_favorite && f.thumbnails.is_empty());
        let _: DriveFileData = ok("DriveFileData thumbs", json!({"uuid": "u", "thumbnails": [thumb]}));
        let _: Thumbnail = ok("Thumbnail", json!({"id": null, "file_id": null, "bucket_file": null,
            "type": null, "size": null}));
        let m: FolderPathMeta = ok("FolderPathMeta", json!({"uuid": "u", "id": null, "deleted": null,
            "removed": null}));
        assert!(m.is_live());
        let k: UserPublicKeyResponse = ok("UserPublicKeyResponse", json!({"publicKey": null, "keys": null}));
        assert!(k.keys.ecc.is_none());
        let l: FileLimits = ok("FileLimits", json!({"versioning": null, "maxUploadFileSize": null,
            "photosAccess": null}));
        assert!(!l.versioning.enabled && !l.photos_access);
        let v: VersioningLimits = ok("VersioningLimits", json!({"enabled": null, "maxFileSize": null,
            "retentionDays": null, "maxVersions": null}));
        assert_eq!((v.max_file_size, v.retention_days, v.max_versions), (0, 0, 0));
        let fv: FileVersion = ok("FileVersion", json!({"id": "1", "networkFileId": null, "size": null}));
        assert!(fv.network_file_id.is_empty());
        let st: FolderStats = ok("FolderStats", json!({"fileCount": null, "totalSize": null,
            "isFileCountExact": null, "isTotalSizeExact": null}));
        assert_eq!(st.file_count, 0);
        let tree: FolderTree = ok("FolderTree", json!({"uuid": "u", "id": null, "files": null,
            "children": [{"uuid": "c", "id": null, "files": null, "children": null}]}));
        assert_eq!((tree.total_files(), tree.total_folders()), (0, 1));
        let r: SearchResult = ok("SearchResult", json!({"id": "1", "itemId": "i", "itemType": "file",
            "name": "n", "similarity": null}));
        assert_eq!(r.similarity, 0.0);
    }

    /// The tree's file objects are the listing's, so a caller taking files
    /// straight from a subtree gets the same timestamps and thumbnails.
    #[test]
    #[allow(deprecated)]
    fn folder_tree_files_carry_the_timestamps_change_detection_needs() {
        let tree: FolderTree = serde_json::from_value(json!({
            "uuid": "root-uuid",
            "plainName": "root",
            "status": "EXISTS",
            "files": [{
                "uuid": "file-uuid",
                "fileId": "network-file-id",
                "bucket": "bucket-id",
                "plainName": "report",
                "type": "pdf",
                "size": 9001,
                "modificationTime": "2026-02-03T04:05:06.000Z",
                "updatedAt": "2026-02-03T04:05:06.789Z",
                "status": "EXISTS",
                "thumbnails": [{
                    "id": 7,
                    "bucket_id": "thumb-bucket",
                    "bucket_file": "thumb-file",
                    "type": "png",
                    "size": 512,
                    "max_width": 300,
                    "max_height": 300
                }]
            }],
            "children": []
        }))
        .unwrap();

        let f = &tree.files[0];
        assert_eq!(f.modified_at(), Some("2026-02-03T04:05:06.000Z"));
        assert_eq!(f.size.0, 9001);
        assert_eq!(f.thumbnails.len(), 1);
        assert_eq!(f.thumbnails[0].bucket_file, "thumb-file");
    }
}
