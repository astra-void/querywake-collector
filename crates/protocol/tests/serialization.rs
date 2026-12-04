//! Protocol serialization tests: golden fixtures captured from a real
//! collector run against PostgreSQL 17, round-trips, forward compatibility
//! and rejection of invalid values.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use querywake_protocol::codec::{CodecError, decode_line, encode_line};
use querywake_protocol::{Batch, Category, Millis, PROTOCOL_VERSION};
use std::path::PathBuf;

fn fixtures() -> Vec<(String, String)> {
    let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../fixtures/protocol/v1");
    let mut out: Vec<(String, String)> = std::fs::read_dir(dir)
        .unwrap()
        .map(|e| e.unwrap().path())
        .filter(|p| p.extension().is_some_and(|e| e == "json"))
        .map(|p| (p.file_stem().unwrap().to_string_lossy().into_owned(), std::fs::read_to_string(p).unwrap()))
        .collect();
    out.sort();
    out
}

fn compact(json: &str) -> String {
    serde_json::to_string(&serde_json::from_str::<serde_json::Value>(json).unwrap()).unwrap()
}

#[test]
fn golden_fixtures_cover_every_category_and_decode() {
    let f = fixtures();
    let names: Vec<&str> = f.iter().map(|(n, _)| n.as_str()).collect();
    for c in Category::ALL {
        assert!(names.contains(&c.as_str()), "missing fixture for {}", c.as_str());
    }
    for (name, json) in &f {
        let b = decode_line(&compact(json)).unwrap_or_else(|e| panic!("{name}: {e}"));
        assert_eq!(b.category().as_str(), name);
        // 1.0 fixtures stay readable by every 1.x consumer.
        assert_eq!(b.protocol_version.major, PROTOCOL_VERSION.major);
        assert!(b.protocol_version.minor <= PROTOCOL_VERSION.minor);
    }
}

fn v1_1_relations() -> String {
    std::fs::read_to_string(PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../fixtures/protocol/v1_1/relations.json")).unwrap()
}

#[test]
fn v1_0_relations_have_no_index_definition() {
    let (_, json) = fixtures().into_iter().find(|(n, _)| n == "relations").unwrap();
    let b = decode_line(&compact(&json)).unwrap();
    let querywake_protocol::Payload::Relations(r) = &b.payload else { panic!("not relations") };
    assert!(r.indexes.iter().all(|i| i.definition.is_none()));
    // Re-encoding a 1.0 batch does not invent the 1.1 field.
    assert!(!encode_line(&b).unwrap().contains("\"definition\""));
}

#[test]
fn v1_1_index_definitions_decode_and_round_trip() {
    let json = v1_1_relations();
    let b = decode_line(&compact(&json)).unwrap();
    assert_eq!((b.protocol_version.major, b.protocol_version.minor), (1, 1));
    let querywake_protocol::Payload::Relations(r) = &b.payload else { panic!("not relations") };
    let def = |name: &str| r.indexes.iter().find(|i| i.name.as_deref() == Some(name)).and_then(|i| i.definition.clone()).unwrap();
    let pk = def("account_pkey");
    assert!(pk.is_primary && pk.is_unique && pk.constraint_types == ["f", "p"]);
    assert!(def("booking_room_during_excl").is_exclusion);
    assert_eq!(def("booking_account_idx").included_attnums, vec![3]);
    let expr = def("account_lower_email_idx");
    assert!(expr.has_expressions && expr.key_attnums == vec![0] && expr.column_names == Some(vec![None]));
    assert!(def("account_active_idx").is_partial);
    assert_eq!(def("account_brin").access_method, "brin");
    let re: serde_json::Value = serde_json::from_str(&encode_line(&b).unwrap()).unwrap();
    assert_eq!(re, serde_json::from_str::<serde_json::Value>(&json).unwrap());
}

#[test]
fn v1_0_consumers_can_read_v1_1_index_rows() {
    // Mirror of the 1.0 IndexRow: a consumer that predates `definition`.
    #[derive(serde::Deserialize)]
    #[allow(dead_code)]
    struct IndexRowV10 {
        indexrelid: u32,
        relid: u32,
        schema: Option<String>,
        name: Option<String>,
        size_estimate_bytes: Option<u64>,
    }
    let v: serde_json::Value = serde_json::from_str(&v1_1_relations()).unwrap();
    let rows: Vec<IndexRowV10> = serde_json::from_value(v["data"]["indexes"].clone()).unwrap();
    assert!(!rows.is_empty());
}

#[test]
fn round_trip_is_lossless() {
    for (name, json) in fixtures() {
        let b = decode_line(&compact(&json)).unwrap();
        let line = encode_line(&b).unwrap();
        assert!(!line.contains('\n'));
        let again = decode_line(&line).unwrap();
        assert_eq!(b, again, "{name}");
        // Field-level equality with the original JSON (no silent loss).
        let orig: serde_json::Value = serde_json::from_str(&json).unwrap();
        let re: serde_json::Value = serde_json::from_str(&line).unwrap();
        assert_eq!(orig, re, "{name}: JSON changed on round trip");
    }
}

#[test]
fn unknown_fields_are_ignored_for_forward_compatibility() {
    let (_, json) = fixtures().into_iter().find(|(n, _)| n == "statements").unwrap();
    let mut v: serde_json::Value = serde_json::from_str(&json).unwrap();
    v["future_envelope_field"] = serde_json::json!({"x": 1});
    v["data"]["future_payload_field"] = serde_json::json!([1, 2]);
    v["protocol_version"]["minor"] = serde_json::json!(PROTOCOL_VERSION.minor + 1);
    assert!(decode_line(&v.to_string()).is_ok());
}

#[test]
fn unknown_major_version_is_rejected() {
    let (_, json) = fixtures().into_iter().next().unwrap();
    let mut v: serde_json::Value = serde_json::from_str(&json).unwrap();
    v["protocol_version"]["major"] = serde_json::json!(PROTOCOL_VERSION.major + 1);
    assert!(matches!(decode_line(&v.to_string()), Err(CodecError::UnsupportedVersion(_))));
}

#[test]
fn invalid_values_are_rejected() {
    let (_, json) = fixtures().into_iter().find(|(n, _)| n == "statements").unwrap();
    let base: serde_json::Value = serde_json::from_str(&json).unwrap();
    // Negative and non-numeric durations.
    let mut v = base.clone();
    v["data"]["rows"][0]["counters"]["total_exec_time"] = serde_json::json!(-1.0);
    assert!(decode_line(&v.to_string()).is_err());
    let mut v = base.clone();
    v["data"]["rows"][0]["counters"]["total_exec_time"] = serde_json::Value::Null;
    assert!(decode_line(&v.to_string()).is_err(), "null must not stand in for a required measurement");
    // Negative counter.
    let mut v = base.clone();
    v["data"]["rows"][0]["counters"]["calls"] = serde_json::json!(-5);
    assert!(decode_line(&v.to_string()).is_err());
    // Idempotency key must match instance and sequence.
    let mut v = base.clone();
    v["batch_id"] = serde_json::json!("other:1");
    assert!(decode_line(&v.to_string()).is_err());
    // Interval end before start.
    let mut v = base;
    let start = v["data"]["interval"]["start"].clone();
    v["data"]["interval"]["start"] = v["data"]["interval"]["end"].clone();
    v["data"]["interval"]["end"] = start;
    assert!(decode_line(&v.to_string()).is_err());
}

#[test]
fn non_finite_values_cannot_be_constructed() {
    assert!(Millis::new(f64::NAN).is_err());
    // serde_json would write NaN as null; Millis makes that path unreachable.
    let ok: Batch = decode_line(&compact(&fixtures().into_iter().find(|(n, _)| n == "statements").unwrap().1)).unwrap();
    assert!(!encode_line(&ok).unwrap().contains("NaN"));
}

#[test]
fn sampled_index_semantics_require_bounded_consistent_positions_and_identity() {
    let mut batch: serde_json::Value = serde_json::from_str(&v1_1_relations()).unwrap();
    let mut row = batch["data"]["indexes"][0].clone();
    row["definition"]["key_attnums"] = serde_json::json!([1]);
    row["definition"]["has_expressions"] = false.into();
    row["definition"]["semantics"] = serde_json::json!({
        "opclass_oids":[1978], "collation_oids":[0], "key_options":[3], "is_ready":true, "is_live":true,
        "is_replica_identity":false,"is_clustered":false,"is_partition":false,"is_partitioned":false,
        "check_xmin":false,"has_custom_options":false
    });
    batch["protocol_version"]["minor"] = 3.into();
    batch["data"]["indexes"] = serde_json::json!([row.clone()]);
    let decoded = decode_line(&batch.to_string()).unwrap();
    assert_eq!(serde_json::from_str::<serde_json::Value>(&encode_line(&decoded).unwrap()).unwrap(), batch);
    batch["data"]["indexes"] = serde_json::json!([row.clone(), row.clone()]);
    assert!(decode_line(&batch.to_string()).is_err());
    let too_many: Vec<_> = (1..=129)
        .map(|id| {
            let mut r = row.clone();
            r["indexrelid"] = id.into();
            r
        })
        .collect();
    batch["data"]["indexes"] = serde_json::json!(too_many);
    assert!(decode_line(&batch.to_string()).is_err());
    for invalid in [serde_json::json!([]), serde_json::json!([0]), serde_json::json!([1978, 1978])] {
        let mut r = row.clone();
        r["definition"]["semantics"]["opclass_oids"] = invalid;
        batch["data"]["indexes"] = serde_json::json!([r]);
        assert!(decode_line(&batch.to_string()).is_err());
    }
}

#[test]
fn maintenance_capture_is_additive_bounded_and_typed() {
    let captured = include_str!("../../../fixtures/protocol/v1_4/relations.json");
    let batch: Batch = serde_json::from_str(captured).unwrap();
    batch.validate().unwrap();
    let querywake_protocol::Payload::Relations(ref rows) = batch.payload else { panic!("expected relations") };
    assert!(rows.tables.iter().all(|r| r.name.is_none() && r.gauges.maintenance.is_some()));
    let mut excessive = batch.clone();
    let querywake_protocol::Payload::Relations(ref mut r) = excessive.payload else { unreachable!() };
    let example = r.tables[0].clone();
    r.tables = (1..=65)
        .map(|relid| {
            let mut row = example.clone();
            row.relid = relid;
            row
        })
        .collect();
    assert!(excessive.validate().is_err());
    let mut value: serde_json::Value = serde_json::from_str(captured).unwrap();
    value["data"]["maintenance_context"]["analyze"] = serde_json::json!(vec![
        serde_json::json!({
            "relation":3,"phase":"future phase","processed":null,"total":null
        });
        9
    ]);
    let bad: Batch = serde_json::from_value(value.clone()).unwrap();
    assert!(bad.validate().is_err());
    value["data"]["maintenance_context"]["analyze"].as_array_mut().unwrap().truncate(1);
    let unknown: Batch = serde_json::from_value(value).unwrap();
    unknown.validate().unwrap();
    assert!(!serde_json::to_string(&unknown).unwrap().contains("future phase"));
}
