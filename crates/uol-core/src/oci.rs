//! The OCI target: a compiled program packed as an OCI image layout.
//!
//! `uol build prog.uol --target oci --out DIR` compiles the program with the
//! Rust target, has the local `rustc` link it into a static Linux executable
//! (the CLI does that part), and this module packs the executable into an image
//! layout as the OCI image specification v1.1 defines it: `oci-layout`,
//! `index.json` and `blobs/sha256/`, holding an image manifest, an image config
//! whose `Entrypoint` runs the executable, and one gzip'd tar layer that holds
//! the executable alone, at `/uol-program`, mode 0755.
//!
//! Nothing here depends on the machine: every time in the layer and the config
//! is one fixed epoch (0, or `SOURCE_DATE_EPOCH`), owners are 0, entries are
//! sorted, the JSON is written with sorted keys and no spaces, and the gzip
//! header carries no time and no OS. The same executable gives the same digests
//! on any machine. The writers are written out here, because the workspace has
//! no tar or gzip crate and this target adds no dependency: the gzip member is
//! made of stored deflate blocks (RFC 1951, section 3.2.4), which every gzip
//! reader accepts and which compress nothing.

use serde_json::{json, Value};
use sha2::{Digest, Sha256};

/// Where the executable sits in the image, and what the entrypoint runs.
pub const PROGRAM_PATH: &str = "uol-program";

/// The name and tag the image is loaded under.
pub const IMAGE_NAME: &str = "uol-program:latest";

pub const MEDIA_INDEX: &str = "application/vnd.oci.image.index.v1+json";
pub const MEDIA_MANIFEST: &str = "application/vnd.oci.image.manifest.v1+json";
pub const MEDIA_CONFIG: &str = "application/vnd.oci.image.config.v1+json";
pub const MEDIA_LAYER: &str = "application/vnd.oci.image.layer.v1.tar+gzip";

/// The prefix of this build's own annotations and labels (reverse DNS of the
/// repository's home, as the image specification asks of custom keys).
pub const ANNOTATION_PREFIX: &str = "io.github.simomistralii.uol";

/// The largest epoch a ustar header holds: eleven octal digits.
pub const MAX_EPOCH: u64 = 0o77777777777;

/// The standard CRC-32 of gzip (ISO 3309, reflected polynomial 0xEDB88320).
pub fn crc32(data: &[u8]) -> u32 {
    let mut table = [0u32; 256];
    for (n, slot) in table.iter_mut().enumerate() {
        let mut c = n as u32;
        for _ in 0..8 {
            c = if c & 1 != 0 {
                0xEDB8_8320 ^ (c >> 1)
            } else {
                c >> 1
            };
        }
        *slot = c;
    }
    let mut crc = 0xFFFF_FFFFu32;
    for &byte in data {
        crc = table[((crc ^ byte as u32) & 0xFF) as usize] ^ (crc >> 8);
    }
    crc ^ 0xFFFF_FFFF
}

/// A gzip member (RFC 1952) whose deflate stream is stored blocks of at most
/// 65,535 bytes. The header has no file name, no time (MTIME 0) and the OS
/// "unknown" (255), so nothing in it depends on the machine that wrote it.
pub fn gzip_stored(data: &[u8]) -> Vec<u8> {
    let blocks = std::cmp::max(1, data.len().div_ceil(65_535));
    let mut out = Vec::with_capacity(data.len() + blocks * 5 + 18);
    out.extend_from_slice(&[0x1f, 0x8b, 8, 0, 0, 0, 0, 0, 0, 255]);
    let mut chunks: Vec<&[u8]> = data.chunks(65_535).collect();
    if chunks.is_empty() {
        chunks.push(&[]);
    }
    let last = chunks.len() - 1;
    for (i, chunk) in chunks.iter().enumerate() {
        // BFINAL in bit 0, BTYPE 00 (stored) in bits 1-2; the rest of the byte
        // is padding to the byte boundary where LEN starts.
        out.push(if i == last { 1 } else { 0 });
        let len = chunk.len() as u16;
        out.extend_from_slice(&len.to_le_bytes());
        out.extend_from_slice(&(!len).to_le_bytes());
        out.extend_from_slice(chunk);
    }
    out.extend_from_slice(&crc32(data).to_le_bytes());
    out.extend_from_slice(&(data.len() as u32).to_le_bytes());
    out
}

/// One entry of a tar archive: a regular file, or a directory when `data` is None.
pub struct TarEntry {
    pub name: String,
    pub mode: u32,
    pub data: Option<Vec<u8>>,
}

fn octal(field: &mut [u8], value: u64) {
    // Zero-padded octal, NUL-terminated, filling the field.
    let digits = field.len() - 1;
    let text = format!("{:0width$o}", value, width = digits);
    field[..digits].copy_from_slice(text.as_bytes());
    field[digits] = 0;
}

/// A POSIX ustar archive of `entries`, sorted by name, every owner 0 with no
/// user or group name, every mtime `mtime`, ending with two zero blocks.
pub fn tar(entries: &[TarEntry], mtime: u64) -> Result<Vec<u8>, String> {
    if mtime > MAX_EPOCH {
        return Err(format!("the time {} does not fit a ustar header", mtime));
    }
    let mut order: Vec<&TarEntry> = entries.iter().collect();
    order.sort_by(|a, b| a.name.as_bytes().cmp(b.name.as_bytes()));
    let mut out = Vec::new();
    for entry in order {
        let name = entry.name.as_bytes();
        if name.is_empty() || name.len() > 100 {
            return Err(format!(
                "the tar name {:?} is empty or longer than 100 bytes",
                entry.name
            ));
        }
        let size = entry.data.as_ref().map(|d| d.len() as u64).unwrap_or(0);
        if size > MAX_EPOCH {
            return Err(format!("{} is too large for a ustar header", entry.name));
        }
        let mut header = [0u8; 512];
        header[..name.len()].copy_from_slice(name);
        octal(&mut header[100..108], (entry.mode & 0o7777) as u64);
        octal(&mut header[108..116], 0);
        octal(&mut header[116..124], 0);
        octal(&mut header[124..136], size);
        octal(&mut header[136..148], mtime);
        header[156] = if entry.data.is_some() { b'0' } else { b'5' };
        header[257..263].copy_from_slice(b"ustar\0");
        header[263..265].copy_from_slice(b"00");
        octal(&mut header[329..337], 0);
        octal(&mut header[337..345], 0);
        // The checksum is summed with its own field read as eight spaces.
        header[148..156].copy_from_slice(b"        ");
        let sum: u32 = header.iter().map(|&b| b as u32).sum();
        let text = format!("{:06o}\0 ", sum);
        header[148..156].copy_from_slice(text.as_bytes());
        out.extend_from_slice(&header);
        if let Some(data) = &entry.data {
            out.extend_from_slice(data);
            let pad = (512 - data.len() % 512) % 512;
            out.extend(std::iter::repeat(0u8).take(pad));
        }
    }
    out.extend(std::iter::repeat(0u8).take(1024));
    Ok(out)
}

/// JSON with every object's keys sorted and no whitespace: one byte string per
/// value, whatever order the value was built in.
pub fn canonical_json(value: &Value) -> String {
    match value {
        Value::Object(map) => {
            let mut keys: Vec<&String> = map.keys().collect();
            keys.sort();
            let fields: Vec<String> = keys
                .iter()
                .map(|k| {
                    format!(
                        "{}:{}",
                        Value::String((*k).clone()),
                        canonical_json(&map[k.as_str()])
                    )
                })
                .collect();
            format!("{{{}}}", fields.join(","))
        }
        Value::Array(items) => {
            format!(
                "[{}]",
                items
                    .iter()
                    .map(canonical_json)
                    .collect::<Vec<_>>()
                    .join(",")
            )
        }
        other => other.to_string(),
    }
}

pub fn sha256_hex(data: &[u8]) -> String {
    Sha256::digest(data)
        .iter()
        .map(|b| format!("{:02x}", b))
        .collect()
}

/// An epoch as RFC 3339 in UTC, `1970-01-01T00:00:00Z` for 0.
pub fn rfc3339(epoch: u64) -> String {
    let days = (epoch / 86_400) as i64;
    let secs = epoch % 86_400;
    // Civil date from a day count (H. Hinnant, "chrono-Compatible Low-Level
    // Date Algorithms", days_from_civil's inverse).
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + if month <= 2 { 1 } else { 0 };
    format!(
        "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}Z",
        year,
        month,
        day,
        secs / 3_600,
        secs % 3_600 / 60,
        secs % 60
    )
}

/// What the image says about itself. None of it is about the machine it was
/// built on: the platform is the executable's, the rest is the program's and
/// the toolchain's.
pub struct ImageInfo {
    /// The OCI architecture name (`amd64`, `arm64`).
    pub architecture: String,
    /// Every time in the image: 0, or `SOURCE_DATE_EPOCH`.
    pub epoch: u64,
    /// The version of UOL that compiled the program.
    pub uol_version: String,
    /// The SHA-256 of the program's source, in hex.
    pub program_sha256: String,
    /// `rustc -V`, which the same digests need.
    pub rustc: String,
}

/// An image layout: its files, each a path relative to the layout's root and
/// its bytes, in the order a tar of it lists them.
pub struct Layout {
    pub files: Vec<(String, Vec<u8>)>,
    pub manifest_digest: String,
    pub config_digest: String,
    pub layer_digest: String,
    pub diff_id: String,
}

/// The OCI architecture name for a Rust host triple, for the hosts this
/// target builds on.
pub fn architecture(triple: &str) -> Option<&'static str> {
    if !triple.contains("-linux-") {
        return None;
    }
    match triple.split('-').next()? {
        "x86_64" => Some("amd64"),
        "aarch64" => Some("arm64"),
        _ => None,
    }
}

/// Whether an executable needs a program interpreter (a dynamic loader) to
/// start: an ELF64 little-endian file with a `PT_INTERP` header does. Err for
/// what is not such a file.
pub fn needs_interpreter(elf: &[u8]) -> Result<bool, String> {
    if elf.len() < 64 || &elf[..4] != b"\x7fELF" {
        return Err("not an ELF file".to_string());
    }
    if elf[4] != 2 || elf[5] != 1 {
        return Err("not a 64-bit little-endian ELF file".to_string());
    }
    let u16_at = |at: usize| u16::from_le_bytes([elf[at], elf[at + 1]]) as usize;
    let mut phoff_bytes = [0u8; 8];
    phoff_bytes.copy_from_slice(&elf[32..40]);
    let phoff = u64::from_le_bytes(phoff_bytes) as usize;
    let phentsize = u16_at(54);
    let phnum = u16_at(56);
    if phentsize < 4 {
        return Err("an ELF program header table with entries too short".to_string());
    }
    for i in 0..phnum {
        let at = phoff
            .checked_add(
                i.checked_mul(phentsize)
                    .ok_or("an ELF header past the file")?,
            )
            .ok_or("an ELF header past the file")?;
        if at.checked_add(4).map_or(true, |end| end > elf.len()) {
            return Err("an ELF program header past the end of the file".to_string());
        }
        let kind = u32::from_le_bytes([elf[at], elf[at + 1], elf[at + 2], elf[at + 3]]);
        if kind == 3 {
            return Ok(true); // PT_INTERP
        }
    }
    Ok(false)
}

fn descriptor(media: &str, data: &[u8]) -> Value {
    json!({"mediaType": media, "digest": format!("sha256:{}", sha256_hex(data)), "size": data.len()})
}

/// The image layout holding `executable` at `/uol-program`.
pub fn layout(executable: &[u8], info: &ImageInfo) -> Result<Layout, String> {
    let layer_tar = tar(
        &[TarEntry {
            name: PROGRAM_PATH.to_string(),
            mode: 0o755,
            data: Some(executable.to_vec()),
        }],
        info.epoch,
    )?;
    let diff_id = format!("sha256:{}", sha256_hex(&layer_tar));
    let layer = gzip_stored(&layer_tar);
    let created = rfc3339(info.epoch);
    let labels = json!({
        format!("{}.version", ANNOTATION_PREFIX): info.uol_version,
        format!("{}.program.sha256", ANNOTATION_PREFIX): info.program_sha256,
        format!("{}.rustc", ANNOTATION_PREFIX): info.rustc,
    });
    let config = json!({
        "architecture": info.architecture,
        "os": "linux",
        "created": created,
        "config": {
            "Entrypoint": [format!("/{}", PROGRAM_PATH)],
            "WorkingDir": "/",
            // nobody: the program reads and writes no file, so it needs no user
            "User": "65534:65534",
            "Labels": labels.clone(),
        },
        "rootfs": {"type": "layers", "diff_ids": [diff_id]},
        "history": [{"created": created, "created_by": "uol build --target oci"}],
    });
    let config_bytes = canonical_json(&config).into_bytes();
    let mut annotations = labels;
    annotations["org.opencontainers.image.created"] = Value::String(created);
    let manifest = json!({
        "schemaVersion": 2,
        "mediaType": MEDIA_MANIFEST,
        "config": descriptor(MEDIA_CONFIG, &config_bytes),
        "layers": [descriptor(MEDIA_LAYER, &layer)],
        "annotations": annotations,
    });
    let manifest_bytes = canonical_json(&manifest).into_bytes();
    let mut manifest_entry = descriptor(MEDIA_MANIFEST, &manifest_bytes);
    manifest_entry["platform"] = json!({"architecture": info.architecture, "os": "linux"});
    // The tag as the image layout names it, and the name containerd (and so
    // `docker load`) gives the image; without it Docker names it "latest".
    manifest_entry["annotations"] = json!({
        "io.containerd.image.name": format!("docker.io/library/{}", IMAGE_NAME),
        "org.opencontainers.image.ref.name": "latest",
    });
    let index =
        json!({"schemaVersion": 2, "mediaType": MEDIA_INDEX, "manifests": [manifest_entry]});
    let index_bytes = canonical_json(&index).into_bytes();
    let blob = |data: &[u8]| format!("blobs/sha256/{}", sha256_hex(data));
    let manifest_digest = format!("sha256:{}", sha256_hex(&manifest_bytes));
    let config_digest = format!("sha256:{}", sha256_hex(&config_bytes));
    let layer_digest = format!("sha256:{}", sha256_hex(&layer));
    let mut files = vec![
        (blob(&config_bytes), config_bytes),
        (blob(&layer), layer),
        (blob(&manifest_bytes), manifest_bytes),
        ("index.json".to_string(), index_bytes),
        (
            "oci-layout".to_string(),
            canonical_json(&json!({"imageLayoutVersion": "1.0.0"})).into_bytes(),
        ),
    ];
    files.sort_by(|a, b| a.0.as_bytes().cmp(b.0.as_bytes()));
    Ok(Layout {
        files,
        manifest_digest,
        config_digest,
        layer_digest,
        diff_id,
    })
}

/// The layout as one tar, the form `docker load` reads: the layout's files
/// with their directories, and Docker's `manifest.json` beside them, which
/// names the same config and layer blobs and the tag `uol-program:latest`.
pub fn layout_tar(layout: &Layout, epoch: u64) -> Result<Vec<u8>, String> {
    let blob = |digest: &str| format!("blobs/sha256/{}", digest.trim_start_matches("sha256:"));
    let docker = json!([{
        "Config": blob(&layout.config_digest),
        "RepoTags": [IMAGE_NAME],
        "Layers": [blob(&layout.layer_digest)],
    }]);
    let mut entries = vec![
        TarEntry {
            name: "blobs/".to_string(),
            mode: 0o755,
            data: None,
        },
        TarEntry {
            name: "blobs/sha256/".to_string(),
            mode: 0o755,
            data: None,
        },
        TarEntry {
            name: "manifest.json".to_string(),
            mode: 0o644,
            data: Some(canonical_json(&docker).into_bytes()),
        },
    ];
    for (path, data) in &layout.files {
        entries.push(TarEntry {
            name: path.clone(),
            mode: 0o644,
            data: Some(data.clone()),
        });
    }
    tar(&entries, epoch)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn info() -> ImageInfo {
        ImageInfo {
            architecture: "amd64".to_string(),
            epoch: 0,
            uol_version: "0.2.0".to_string(),
            program_sha256: sha256_hex(b"mode audit\nprint(1)\n"),
            rustc: "rustc 1.97.0 (2d8144b78 2026-07-07)".to_string(),
        }
    }

    /// A reader of stored-block gzip, written from RFC 1951 and 1952
    /// independently of the writer, to read back what it wrote.
    fn gunzip_stored(gz: &[u8]) -> Vec<u8> {
        assert_eq!(&gz[..3], &[0x1f, 0x8b, 8]);
        assert_eq!(gz[3], 0, "no optional header fields");
        let mut at = 10;
        let mut out = Vec::new();
        loop {
            let head = gz[at];
            assert_eq!(head >> 1 & 3, 0, "stored blocks only");
            let len = u16::from_le_bytes([gz[at + 1], gz[at + 2]]);
            let nlen = u16::from_le_bytes([gz[at + 3], gz[at + 4]]);
            assert_eq!(len, !nlen);
            out.extend_from_slice(&gz[at + 5..at + 5 + len as usize]);
            at += 5 + len as usize;
            if head & 1 == 1 {
                break;
            }
        }
        let crc = u32::from_le_bytes([gz[at], gz[at + 1], gz[at + 2], gz[at + 3]]);
        let size = u32::from_le_bytes([gz[at + 4], gz[at + 5], gz[at + 6], gz[at + 7]]);
        assert_eq!(at + 8, gz.len(), "nothing after the trailer");
        assert_eq!(crc, crc32(&out));
        assert_eq!(size as usize, out.len());
        out
    }

    #[test]
    fn crc32_matches_the_check_value() {
        // The check value of CRC-32/ISO-HDLC, and the empty input.
        assert_eq!(crc32(b"123456789"), 0xCBF4_3926);
        assert_eq!(crc32(b""), 0);
        assert_eq!(
            crc32(b"The quick brown fox jumps over the lazy dog"),
            0x414F_A339
        );
    }

    #[test]
    fn gzip_round_trips_across_block_boundaries() {
        for size in [0usize, 1, 65_534, 65_535, 65_536, 200_000] {
            let data: Vec<u8> = (0..size).map(|i| (i * 7 + i / 300) as u8).collect();
            let gz = gzip_stored(&data);
            assert_eq!(gunzip_stored(&gz), data, "{} bytes", size);
            assert_eq!(
                gz.len(),
                data.len() + 18 + 5 * std::cmp::max(1, size.div_ceil(65_535)),
                "{} bytes",
                size
            );
            assert_eq!(&gz[4..8], &[0, 0, 0, 0], "no time in the header");
            assert_eq!(gz[9], 255, "the OS is unknown");
        }
    }

    #[test]
    fn a_tar_header_has_a_valid_checksum_and_no_host_data() {
        let archive = tar(
            &[
                TarEntry {
                    name: "b".to_string(),
                    mode: 0o755,
                    data: Some(b"hello".to_vec()),
                },
                TarEntry {
                    name: "a/".to_string(),
                    mode: 0o755,
                    data: None,
                },
            ],
            0,
        )
        .unwrap();
        assert_eq!(archive.len(), 512 + 512 + 512 + 1024);
        // sorted: the directory first
        assert_eq!(&archive[..2], b"a/");
        assert_eq!(archive[156], b'5');
        let header = &archive[512..1024];
        assert_eq!(&header[..2], b"b\0");
        assert_eq!(&header[100..108], b"0000755\0");
        assert_eq!(&header[108..124], b"0000000\00000000\0");
        assert_eq!(&header[124..136], b"00000000005\0");
        assert_eq!(&header[136..148], b"00000000000\0");
        assert_eq!(&header[257..265], b"ustar\x0000");
        assert!(
            header[265..329].iter().all(|&b| b == 0),
            "no user or group name"
        );
        let mut blank = header.to_vec();
        blank[148..156].copy_from_slice(b"        ");
        let sum: u32 = blank.iter().map(|&b| b as u32).sum();
        let stored = std::str::from_utf8(&header[148..154]).unwrap();
        assert_eq!(u32::from_str_radix(stored, 8).unwrap(), sum);
        assert_eq!(&archive[1024..1029], b"hello");
        assert!(archive[1029..].iter().all(|&b| b == 0));
        assert!(tar(&[], MAX_EPOCH + 1).is_err());
        assert!(tar(
            &[TarEntry {
                name: "x".repeat(101),
                mode: 0,
                data: None
            }],
            0
        )
        .is_err());
    }

    #[test]
    fn canonical_json_sorts_keys_at_every_depth() {
        let value = json!({"b": [{"z": 1, "a": "é\"x"}], "a": null});
        assert_eq!(
            canonical_json(&value),
            r#"{"a":null,"b":[{"a":"é\"x","z":1}]}"#
        );
    }

    #[test]
    fn rfc3339_dates() {
        assert_eq!(rfc3339(0), "1970-01-01T00:00:00Z");
        assert_eq!(rfc3339(951_782_400), "2000-02-29T00:00:00Z");
        assert_eq!(rfc3339(1_798_418_096), "2026-12-28T00:34:56Z");
        assert_eq!(rfc3339(MAX_EPOCH), "2242-03-16T12:56:31Z");
    }

    #[test]
    fn architectures() {
        assert_eq!(architecture("x86_64-unknown-linux-gnu"), Some("amd64"));
        assert_eq!(architecture("aarch64-unknown-linux-gnu"), Some("arm64"));
        assert_eq!(architecture("x86_64-apple-darwin"), None);
        assert_eq!(architecture("riscv64gc-unknown-linux-gnu"), None);
    }

    #[test]
    fn an_elf_with_an_interpreter_is_told_apart() {
        let mut elf = vec![0u8; 64 + 2 * 56];
        elf[..4].copy_from_slice(b"\x7fELF");
        elf[4] = 2;
        elf[5] = 1;
        elf[32..40].copy_from_slice(&64u64.to_le_bytes());
        elf[54..56].copy_from_slice(&56u16.to_le_bytes());
        elf[56..58].copy_from_slice(&2u16.to_le_bytes());
        elf[64..68].copy_from_slice(&1u32.to_le_bytes()); // PT_LOAD
        assert_eq!(needs_interpreter(&elf), Ok(false));
        elf[120..124].copy_from_slice(&3u32.to_le_bytes()); // PT_INTERP
        assert_eq!(needs_interpreter(&elf), Ok(true));
        elf[120..124].copy_from_slice(&1u32.to_le_bytes());
        elf[56..58].copy_from_slice(&3u16.to_le_bytes()); // a header past the end
        assert!(needs_interpreter(&elf).is_err());
        assert!(needs_interpreter(b"#!/bin/sh\n").is_err());
    }

    #[test]
    fn the_layout_is_consistent_and_reproducible() {
        let exe = b"\x7fELF not really".to_vec();
        let one = layout(&exe, &info()).unwrap();
        let two = layout(&exe, &info()).unwrap();
        assert_eq!(one.files, two.files);
        assert_eq!(one.manifest_digest, two.manifest_digest);
        let names: Vec<&str> = one.files.iter().map(|(n, _)| n.as_str()).collect();
        assert_eq!(names.len(), 5);
        assert_eq!(&names[3..], &["index.json", "oci-layout"]);
        for (name, data) in &one.files {
            if let Some(hex) = name.strip_prefix("blobs/sha256/") {
                assert_eq!(hex, sha256_hex(data), "a blob is named by its digest");
            }
            if !name.ends_with(one.layer_digest.trim_start_matches("sha256:")) {
                let value: Value = serde_json::from_slice(data).unwrap();
                assert_eq!(
                    canonical_json(&value).as_bytes(),
                    &data[..],
                    "{} is canonical",
                    name
                );
            }
        }
        let get = |digest: &str| {
            let hex = digest.trim_start_matches("sha256:");
            &one.files.iter().find(|(n, _)| n.ends_with(hex)).unwrap().1
        };
        let manifest: Value = serde_json::from_slice(get(&one.manifest_digest)).unwrap();
        assert_eq!(manifest["mediaType"], MEDIA_MANIFEST);
        assert_eq!(manifest["config"]["digest"], one.config_digest.as_str());
        assert_eq!(manifest["layers"][0]["mediaType"], MEDIA_LAYER);
        assert_eq!(manifest["layers"][0]["size"], get(&one.layer_digest).len());
        let config: Value = serde_json::from_slice(get(&one.config_digest)).unwrap();
        assert_eq!(config["config"]["Entrypoint"][0], "/uol-program");
        assert_eq!(config["rootfs"]["diff_ids"][0], one.diff_id.as_str());
        let layer_tar = gunzip_stored(get(&one.layer_digest));
        assert_eq!(format!("sha256:{}", sha256_hex(&layer_tar)), one.diff_id);
        assert_eq!(&layer_tar[512..512 + exe.len()], &exe[..]);
        // another epoch, another program: other digests
        let mut later = info();
        later.epoch = 1_700_000_000;
        assert_ne!(
            layout(&exe, &later).unwrap().manifest_digest,
            one.manifest_digest
        );
        let mut other = info();
        other.program_sha256 = sha256_hex(b"other");
        assert_ne!(
            layout(&exe, &other).unwrap().manifest_digest,
            one.manifest_digest
        );
        // the tar form holds the same files, and is reproducible too
        let whole = layout_tar(&one, 0).unwrap();
        assert_eq!(whole, layout_tar(&two, 0).unwrap());
        assert_eq!(&whole[..7], b"blobs/\0");
    }
}
