// SPDX-License-Identifier: GPL-3.0-or-later
//! A list of the crypto that was in use (CBOM), in the format CycloneDX 1.6.

use super::reader::{IntervalSummary, filter_text};
use super::table::{Column, Totals};
use super::{Filter, InvalidStream, View, loss_text};
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};
use std::io::BufRead;

const COLUMNS: &[Column] = &[
    Column::Family,
    Column::Algorithm,
    Column::Driver,
    Column::Key,
    Column::Operation,
    Column::Outcome,
    Column::OriginKind,
    Column::Caller,
    Column::Command,
];

/// An algorithm with one size of key.
#[derive(Default)]
struct Asset {
    primitive: &'static str,
    operations: BTreeSet<String>,
    drivers: BTreeSet<String>,
    origins: BTreeSet<String>,
    /// Paths of programs, or names when the path is not known.
    programs: BTreeSet<String>,
    by_the_kernel: bool,
    calls: u64,
    failed: u64,
    /// Calls with a key whose size nobody knows.
    unknown_key: bool,
}

/// Reads a saved capture and lists what it used, with the calls that pass
/// `filter`. `true` when nothing was missing in it. `serial` is a new UUID: each
/// document needs its own.
///
/// # Errors
///
/// The file is not a valid capture.
pub fn cyclonedx(
    reader: impl BufRead,
    filter: Filter,
    serial: &str,
) -> Result<(String, bool), InvalidStream> {
    let view = View {
        wide: true,
        ..View::default()
    };
    let tables = (Totals::outer(COLUMNS, view), Totals::outer(COLUMNS, view));
    let filters = filter.describe();
    let summary = IntervalSummary::read_into(tables, reader, view, filter)?;
    let mut assets: BTreeMap<(String, String), Asset> = BTreeMap::new();
    for table in [&summary.totals, &summary.library] {
        for (cells, calls, _) in table.numbers() {
            let [
                family,
                algorithm,
                driver,
                key,
                operation,
                outcome,
                origin,
                caller,
                command,
            ] = cells
            else {
                continue;
            };
            // The end of its use is no use.
            if operation == "destroy" {
                continue;
            }
            let bits = match key.as_str() {
                "?" | "-" => "",
                bits => bits,
            };
            let asset = assets
                .entry((algorithm.clone(), bits.to_owned()))
                .or_default();
            asset.primitive = primitive(family, algorithm, operation).unwrap_or(asset.primitive);
            asset.operations.insert(operation.clone());
            asset
                .drivers
                .extend((driver != "-").then(|| driver.clone()));
            asset.origins.insert(origin.clone());
            if caller == "kernel" {
                asset.by_the_kernel = true;
            } else {
                asset.programs.insert(command.clone());
            }
            asset.unknown_key |= key == "?";
            asset.calls = asset.calls.saturating_add(calls);
            if outcome == "error" {
                asset.failed = asset.failed.saturating_add(calls);
            }
        }
    }
    fold_allocations(&mut assets);
    let complete = summary.is_complete();
    let mut document = document(&summary, &assets, complete, &filters);
    document["serialNumber"] = json!(format!("urn:uuid:{}", serial.trim()));
    let mut text = serde_json::to_string_pretty(&document).unwrap_or_default();
    text.push('\n');
    Ok((text, complete))
}

/// To allocate an algorithm is not to use it: when the same algorithm also has
/// other calls, with the size of their keys, those say more. And the kernel has no
/// algorithm that could never be allocated: anybody can ask for any name.
fn fold_allocations(assets: &mut BTreeMap<(String, String), Asset>) {
    let used: BTreeSet<String> = (assets.iter())
        .filter(|(_, asset)| asset.operations.iter().any(|one| one != "alloc"))
        .map(|((algorithm, _), _)| algorithm.clone())
        .collect();
    assets.retain(|(algorithm, _), asset| {
        let only_allocated = asset.operations.iter().all(|one| one == "alloc");
        !only_allocated || (asset.failed < asset.calls && !used.contains(algorithm))
    });
}

fn property(name: &str, value: impl ToString) -> Value {
    json!({"name": format!("kryprobe:{name}"), "value": value.to_string()})
}

fn document(
    summary: &IntervalSummary,
    assets: &BTreeMap<(String, String), Asset>,
    complete: bool,
    filters: &BTreeMap<String, Vec<String>>,
) -> Value {
    let mut about = Vec::new();
    let mut kernels = BTreeSet::new();
    let mut hosts = BTreeSet::new();
    let (mut version, mut end) = ("", "");
    for capture in &summary.captures {
        let start = &capture.start;
        about.push(property("begin", &start.time));
        about.push(property("end", &capture.last_time));
        about.extend(start.fips.as_ref().map(|mode| property("fips-mode", mode)));
        about.extend(
            capture
                .filters()
                .map(|filters| property("captured-only", filters)),
        );
        about.extend(
            (capture.loss.iter())
                .map(|(reason, count)| property("missing", loss_text(reason, *count))),
        );
        if start.library.is_none() {
            about.push(property("not-observed", "crypto library"));
        }
        let hidden = (start.hooks_unavailable.iter()).chain(&capture.library_unavailable);
        about.extend(hidden.map(|function| property("not-observed", function)));
        kernels.insert(&start.kernel);
        hosts.extend(&start.host);
        (version, end) = (&start.version, &capture.last_time);
    }
    if !filters.is_empty() {
        about.push(property("exported-only", filter_text(filters)));
    }
    about.push(property("complete", complete));
    let kernels: Vec<_> = kernels.into_iter().map(String::as_str).collect();
    let hosts: Vec<_> = hosts.into_iter().map(String::as_str).collect();
    if !hosts.is_empty() {
        about.push(property("host", hosts.join(", ")));
    }

    let mut components = Vec::new();
    let mut uses: BTreeMap<&str, Vec<String>> = BTreeMap::new();
    let (mut provided, mut used_by_the_kernel) = (Vec::new(), Vec::new());
    for ((algorithm, bits), asset) in assets {
        let reference = match bits.as_str() {
            "" => format!("algorithm:{algorithm}"),
            bits => format!("algorithm:{algorithm}:{bits}"),
        };
        components.push(component(algorithm, bits, asset, &reference));
        for program in &asset.programs {
            uses.entry(program).or_default().push(reference.clone());
        }
        if asset.by_the_kernel {
            used_by_the_kernel.push(reference.clone());
        }
        provided.push(reference);
    }
    let mut dependencies = vec![json!({
        "ref": "kernel", "provides": provided, "dependsOn": used_by_the_kernel,
    })];
    for (program, algorithms) in uses {
        let reference = format!("program:{program}");
        components.push(json!({
            "type": "application", "bom-ref": reference, "name": program,
        }));
        dependencies.push(json!({"ref": reference, "dependsOn": algorithms}));
    }
    json!({
        "$schema": "http://cyclonedx.org/schema/bom-1.6.schema.json",
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "version": 1,
        "metadata": {
            "timestamp": end,
            "tools": {"components": [
                {"type": "application", "name": "kryprobe", "version": version}
            ]},
            "component": {
                "type": "operating-system", "bom-ref": "kernel", "name": "Linux",
                "version": kernels.join(", "),
            },
            "properties": about,
        },
        "components": components,
        "dependencies": dependencies,
    })
}

fn component(algorithm: &str, bits: &str, asset: &Asset, reference: &str) -> Value {
    let primitive = match asset.primitive {
        "" => "unknown",
        known => known,
    };
    let functions: BTreeSet<_> = (asset.operations.iter())
        .filter_map(|operation| function(asset.primitive, operation))
        .collect();
    let mut algorithm_properties = json!({"primitive": primitive});
    if !functions.is_empty() {
        algorithm_properties["cryptoFunctions"] = json!(functions);
    }
    if let Some(mode) = mode(algorithm) {
        algorithm_properties["mode"] = json!(mode);
    }
    if let Some(size) = parameter(algorithm, bits) {
        algorithm_properties["parameterSetIdentifier"] = json!(size);
    }
    let mut properties = vec![property("calls", asset.calls)];
    if asset.failed > 0 {
        properties.push(property("failed-calls", asset.failed));
    }
    if !bits.is_empty() {
        properties.push(property("key-bits", bits));
    } else if asset.unknown_key {
        properties.push(property("key-bits", "unknown"));
    }
    properties.extend(asset.origins.iter().map(|one| property("origin", one)));
    properties.extend(asset.drivers.iter().map(|one| property("driver", one)));
    json!({
        "type": "cryptographic-asset",
        "bom-ref": reference,
        "name": algorithm,
        "cryptoProperties": {
            "assetType": "algorithm",
            "algorithmProperties": algorithm_properties,
        },
        "properties": properties,
    })
}

/// What CycloneDX calls this kind of algorithm. `None` when only other calls of
/// the algorithm can tell.
fn primitive(family: &str, algorithm: &str, operation: &str) -> Option<&'static str> {
    const MACS: [&str; 9] = [
        "hmac(", "cmac(", "xcbc(", "cbcmac(", "vmac", "poly1305", "ghash", "polyval", "nh",
    ];
    const CHECKSUMS: [&str; 4] = ["crc", "xxhash", "adler", "michael"];
    const STREAM: [&str; 5] = ["chacha", "xchacha", "salsa", "arc4", "ecb(arc4"];
    const AUTHENTICATED: [&str; 11] = [
        "gcm(",
        "ccm(",
        "rfc4106(",
        "rfc4309(",
        "rfc4543(",
        "rfc7539",
        "authenc",
        "seqiv(",
        "echainiv(",
        "aegis",
        "krb5enc",
    ];
    const HASHES: [&str; 11] = [
        "sha",
        "md4",
        "md5",
        "blake2",
        "sm3",
        "rmd",
        "wp",
        "streebog",
        "tgr",
        "essiv-hash",
        "shake",
    ];
    const SIGNATURES: [&str; 4] = ["pkcs1", "ecdsa", "x962(", "mldsa"];
    let name = algorithm.trim_start_matches('_');
    let is = |list: &[&str]| list.iter().any(|start| name.starts_with(start));
    Some(match (family, operation) {
        ("rng", _) => "drbg",
        _ if name.contains("drbg") || name.contains("rng") => "drbg",
        _ if is(&CHECKSUMS) => "other",
        _ if is(&MACS) => "mac",
        ("aead", _) => "ae",
        _ if is(&AUTHENTICATED) || name.contains("chacha20poly1305") => "ae",
        ("ahash" | "shash", _) => "hash",
        _ if is(&HASHES) => "hash",
        ("skcipher", _) if is(&STREAM) => "stream-cipher",
        ("skcipher", _) => "block-cipher",
        (_, "derive" | "generate") => "key-agree",
        ("akcipher" | "public-key", "sign" | "verify") => "signature",
        ("akcipher" | "public-key", "encrypt" | "decrypt") => "pke",
        ("library", _) if is(&STREAM) => "stream-cipher",
        ("library", "encrypt" | "decrypt" | "crypt" | "setkey") => "block-cipher",
        _ if is(&SIGNATURES) => "signature",
        _ => return None,
    })
}

/// What CycloneDX calls this operation.
fn function(primitive: &str, operation: &str) -> Option<&'static str> {
    Some(match (primitive, operation) {
        ("mac", "digest" | "final" | "finup" | "update") => "tag",
        ("hash", "digest" | "final" | "finup" | "update") => "digest",
        ("drbg", "generate" | "reset") => "generate",
        (_, "encrypt" | "encrypt-update" | "encrypt-final") => "encrypt",
        (_, "decrypt" | "decrypt-update" | "decrypt-final") => "decrypt",
        (_, "derive") => "keyderive",
        (_, "generate") => "keygen",
        (_, "sign") => "sign",
        (_, "verify") => "verify",
        // For example `crypt` of a stream cipher: nobody knows which one.
        (_, "crypt") => "unknown",
        _ => return None,
    })
}

/// The mode of a block cipher, from a name such as `rfc4106(gcm(aes))`.
fn mode(algorithm: &str) -> Option<&'static str> {
    let has = |part: &str| {
        (algorithm.match_indices(part))
            .any(|(at, _)| at == 0 || !algorithm.as_bytes()[at - 1].is_ascii_alphanumeric())
    };
    [
        ("gcm(", "gcm"),
        ("ccm(", "ccm"),
        ("cbc(", "cbc"),
        ("ctr(", "ctr"),
        ("ecb(", "ecb"),
        ("cfb(", "cfb"),
        ("ofb(", "ofb"),
        ("xts(", "other"),
        ("lrw(", "other"),
        ("cts(", "other"),
        ("xctr(", "other"),
    ]
    .into_iter()
    .find(|(part, _)| has(part))
    .map(|(_, mode)| mode)
}

/// `256` for AES-256 and SHA-256. The key of XTS is two keys of AES.
fn parameter(algorithm: &str, bits: &str) -> Option<String> {
    if algorithm.contains("aes") {
        let bits: u64 = bits.parse().ok()?;
        let bits = if algorithm.contains("xts(") {
            bits / 2
        } else if algorithm.contains("lrw(") {
            // Behind it is a block for the tweak.
            bits.saturating_sub(128)
        } else {
            bits
        };
        return [128, 192, 256].contains(&bits).then(|| bits.to_string());
    }
    ["224", "256", "384", "512"]
        .into_iter()
        .find(|size| [format!("sha{size}"), format!("sha3-{size}")].contains(&algorithm.to_owned()))
        .map(str::to_owned)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn example(filter: &[(&str, &str)]) -> Value {
        let mut chosen = Filter::default();
        for (name, value) in filter {
            chosen.add(name, value).expect("a filter");
        }
        let lines = include_str!("../../../../docs/example.jsonl");
        let (text, complete) = cyclonedx(lines.as_bytes(), chosen, "a\n").expect("a capture");
        assert!(complete);
        serde_json::from_str(&text).expect("JSON")
    }

    fn named<'a>(document: &'a Value, reference: &str) -> &'a Value {
        let components = document["components"].as_array().expect("components");
        let found = components.iter().find(|one| one["bom-ref"] == reference);
        found.unwrap_or_else(|| panic!("{reference}: {document:#}"))
    }

    #[test]
    fn a_list_of_crypto_names_algorithms_and_who_uses_them() {
        let document = example(&[]);
        let disk = named(&document, "algorithm:xts(aes):512");
        let properties = &disk["cryptoProperties"]["algorithmProperties"];
        assert_eq!(properties["primitive"], "block-cipher");
        assert_eq!(properties["parameterSetIdentifier"], "256", "two keys");
        assert_eq!(properties["cryptoFunctions"], json!(["decrypt", "encrypt"]));
        // What only the kernel does belongs to the kernel, not to `kworker`.
        let depends = |on: &str| {
            let all = document["dependencies"].as_array().expect("dependencies");
            let one = all.iter().find(|one| one["ref"] == on).expect(on);
            one["dependsOn"].to_string()
        };
        assert!(depends("kernel").contains("\"algorithm:xts(aes):512\""));
        assert!(depends("kernel").contains("\"algorithm:chacha20poly1305:256\""));
        let python = depends("program:/usr/bin/python3.15");
        assert!(python.contains("algorithm:cbc(aes):128") && !python.contains("xts(aes)"));
        // Allocated and then used with a key: listed once.
        assert!(!document.to_string().contains("\"algorithm:cbc(aes)\""));
        // No reference leads nowhere, and none is there twice.
        let components = document["components"].as_array().expect("components");
        let known: BTreeSet<_> = (components.iter())
            .map(|one| one["bom-ref"].as_str().expect("a name"))
            .collect();
        assert_eq!(known.len(), components.len());
        for one in document["dependencies"].as_array().expect("dependencies") {
            for other in ["dependsOn", "provides"] {
                for name in one[other].as_array().into_iter().flatten() {
                    assert!(known.contains(name.as_str().expect("a name")), "{name}");
                }
            }
        }
    }

    #[test]
    fn a_filter_limits_the_list() {
        let document = example(&[("origin", "ipsec")]);
        let text = document["components"].to_string();
        assert!(
            text.contains("rfc4106(gcm(aes))") && !text.contains("xts(aes)"),
            "{text}"
        );
        // Who gets only this file must know it.
        let about = document["metadata"]["properties"].to_string();
        assert!(about.contains("kryprobe:exported-only"), "{about}");
        assert!(about.contains("origin ipsec"), "{about}");
        let all = example(&[]);
        assert!(!all.to_string().contains("exported-only"));
        assert_eq!(all["serialNumber"], "urn:uuid:a");
    }

    #[test]
    fn what_the_capture_could_not_see_is_said() {
        let lines = include_str!("../../../../docs/example.jsonl");
        let hidden = "\"functions_unavailable\":[\"aes_encrypt\"]";
        let lines = lines.replacen("\"functions_unavailable\":[]", hidden, 1);
        assert!(lines.contains(hidden), "the example has another form");
        let read = cyclonedx(lines.as_bytes(), Filter::default(), "a").expect("a capture");
        assert!(read.0.contains("aes_encrypt"), "{}", read.0);
    }

    #[test]
    fn a_name_that_somebody_tried_is_no_algorithm() {
        let asset = |operation: &str, calls, failed| Asset {
            operations: BTreeSet::from([operation.to_owned()]),
            calls,
            failed,
            ..Asset::default()
        };
        let mut assets = BTreeMap::from([
            (("invented".to_owned(), String::new()), asset("alloc", 2, 2)),
            (
                ("allocated".to_owned(), String::new()),
                asset("alloc", 2, 1),
            ),
            (
                ("failing".to_owned(), String::new()),
                asset("encrypt", 2, 2),
            ),
        ]);
        fold_allocations(&mut assets);
        let left: Vec<_> = assets.keys().map(|(name, _)| name.as_str()).collect();
        assert_eq!(left, ["allocated", "failing"]);
    }

    #[test]
    fn names_of_the_kernel_become_words_of_cyclonedx() {
        for (family, algorithm, operation, expected) in [
            (
                "aead",
                "authenc(hmac(sha256),cbc(aes))",
                "encrypt",
                Some("ae"),
            ),
            (
                "skcipher",
                "essiv(cbc(aes),sha256)",
                "decrypt",
                Some("block-cipher"),
            ),
            ("skcipher", "xchacha20", "encrypt", Some("stream-cipher")),
            ("ahash", "cmac(aes)", "digest", Some("mac")),
            ("shash", "crc32c", "digest", Some("other")),
            ("any", "gcm(aes)", "alloc", Some("ae")),
            ("any", "drbg_nopr_ctr_aes256", "alloc", Some("drbg")),
            ("any", "ecdsa-nist-p256", "alloc", Some("signature")),
            ("akcipher", "pkcs1pad(rsa)", "encrypt", Some("pke")),
            ("public-key", "mldsa65", "verify", Some("signature")),
            ("public-key", "ecdh", "derive", Some("key-agree")),
            ("library", "chacha20poly1305", "encrypt", Some("ae")),
            ("library", "cbc(aes)", "encrypt", Some("block-cipher")),
            ("library", "sha3-256", "digest", Some("hash")),
            ("any", "a-new-algorithm", "alloc", None),
        ] {
            assert_eq!(
                primitive(family, algorithm, operation),
                expected,
                "{algorithm}"
            );
        }
        assert_eq!(mode("seqiv(rfc4106(gcm(aes)))"), Some("gcm"));
        assert_eq!(mode("xctr(aes)"), Some("other"));
        assert_eq!(mode("sha256"), None);
        assert_eq!(parameter("xts(aes)", "256").as_deref(), Some("128"));
        assert_eq!(parameter("lrw(aes)", "256").as_deref(), Some("128"));
        assert_eq!(parameter("hmac(sha256)", "512"), None);
        assert_eq!(parameter("aes", ""), None);
    }
}
