use anyhow::{Result, ensure};
use bson::{RawBsonRef, RawDocument};
use serde_json::{Value, json};
use std::collections::HashSet;

fn invalid() -> anyhow::Error {
    anyhow::anyhow!("invalid BSON archive envelope")
}
fn document(raw: &RawDocument, depth: usize) -> Result<()> {
    ensure!(depth <= 64, "BSON nesting exceeds gateway limit");
    let mut names = HashSet::new();
    for entry in raw {
        let (name, item) = entry.map_err(|_| invalid())?;
        ensure!(names.insert(name), "duplicate BSON field");
        value(item, depth)?;
    }
    Ok(())
}
fn value(item: RawBsonRef<'_>, depth: usize) -> Result<()> {
    ensure!(depth <= 64, "BSON nesting exceeds gateway limit");
    match item {
        RawBsonRef::Document(raw) => document(raw, depth + 1)?,
        RawBsonRef::Array(raw) => {
            for item in raw {
                value(item.map_err(|_| invalid())?, depth + 1)?;
            }
        }
        RawBsonRef::JavaScriptCodeWithScope(raw) => document(raw.scope, depth + 1)?,
        _ => {}
    }
    Ok(())
}
/// Extended JSON is a readable typed preview. The original BSON hex remains authoritative.
pub fn preview(data: &Value) -> Result<Value> {
    let encoded = data
        .get("_coldctl_bson")
        .and_then(Value::as_str)
        .ok_or_else(invalid)?;
    ensure!(
        encoded.len() <= 60 * 1024 && encoded.len() % 2 == 0,
        "BSON envelope exceeds gateway byte limit"
    );
    fn digit(b: u8) -> Result<u8> {
        match b {
            b'0'..=b'9' => Ok(b - b'0'),
            b'a'..=b'f' => Ok(b - b'a' + 10),
            _ => Err(invalid()),
        }
    }
    let bytes = encoded
        .as_bytes()
        .chunks_exact(2)
        .map(|v| Ok(digit(v[0])? * 16 + digit(v[1])?))
        .collect::<Result<Vec<_>>>()?;
    let raw = RawDocument::from_bytes(&bytes).map_err(|_| invalid())?;
    document(raw, 0)?;
    let key = raw.get_object_id("_id").map_err(|_| invalid())?.to_hex();
    ensure!(
        data.get("_id").and_then(Value::as_str) == Some(key.as_str()),
        "BSON envelope key mismatch"
    );
    let decoded: bson::Document = bson::from_slice(&bytes).map_err(|_| invalid())?;
    Ok(
        json!({"encoding": "bson-hex-v1", "extended_json": bson::Bson::Document(decoded).into_canonical_extjson()}),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn preview_preserves_types_and_presence_and_rejects_corruption() {
        let id = bson::oid::ObjectId::from_bytes([255; 12]);
        let bytes = bson::to_vec(&bson::doc! {"_id": id, "wide": i64::MAX, "null": bson::Bson::Null, "date": bson::DateTime::from_millis(0)}).unwrap();
        let hex: String = bytes.iter().map(|b| format!("{b:02x}")).collect();
        let row = json!({"_id":id.to_hex(), "_coldctl_bson":hex});
        let result = preview(&row).unwrap();
        assert_eq!(
            result["extended_json"]["wide"]["$numberLong"],
            i64::MAX.to_string()
        );
        assert!(result["extended_json"].get("missing").is_none());
        assert_eq!(result["extended_json"]["null"], Value::Null);
        let mut bad = row;
        bad["_id"] = json!("000000000000000000000000");
        assert!(preview(&bad).is_err());
        bad["_coldctl_bson"] = json!("ff");
        assert!(preview(&bad).is_err());
    }
}
