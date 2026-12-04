//! Decode the untrusted JSON before interpreting EXPLAIN fields. A value budget
//! also bounds wide arrays of scalar/unknown metadata which do not count as nodes.
use crate::parse::{Limits, PlanError};
use serde::de::{DeserializeSeed, Error, MapAccess, SeqAccess, Visitor};
use serde_json::{Map, Value};
use std::fmt;

const MAX_STRING: usize = 16_384;
const MAX_VALUES: usize = 262_144;

struct Budget<'a>(&'a mut usize);

impl<'de> DeserializeSeed<'de> for Budget<'_> {
    type Value = Value;
    fn deserialize<D: serde::Deserializer<'de>>(self, d: D) -> Result<Value, D::Error> {
        *self.0 = self.0.checked_sub(1).ok_or_else(|| D::Error::custom("value budget exceeded"))?;
        d.deserialize_any(self)
    }
}
impl<'de> Visitor<'de> for Budget<'_> {
    type Value = Value;
    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("bounded JSON")
    }
    fn visit_unit<E: Error>(self) -> Result<Value, E> {
        Ok(Value::Null)
    }
    fn visit_bool<E: Error>(self, b: bool) -> Result<Value, E> {
        Ok(Value::Bool(b))
    }
    fn visit_i64<E: Error>(self, n: i64) -> Result<Value, E> {
        Ok(n.into())
    }
    fn visit_u64<E: Error>(self, n: u64) -> Result<Value, E> {
        Ok(n.into())
    }
    fn visit_f64<E: Error>(self, n: f64) -> Result<Value, E> {
        serde_json::Number::from_f64(n).map(Value::Number).ok_or_else(|| E::custom("invalid number"))
    }
    fn visit_str<E: Error>(self, s: &str) -> Result<Value, E> {
        if s.len() > MAX_STRING {
            return Err(E::custom("oversized string"));
        }
        Ok(Value::String(s.to_owned()))
    }
    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Value, A::Error> {
        let mut out = Vec::new();
        while let Some(v) = seq.next_element_seed(Budget(self.0))? {
            out.push(v);
        }
        Ok(Value::Array(out))
    }
    fn visit_map<A: MapAccess<'de>>(self, mut obj: A) -> Result<Value, A::Error> {
        let mut out = Map::new();
        while let Some(k) = obj.next_key::<String>()? {
            if k.len() > 128 || out.contains_key(&k) {
                return Err(A::Error::custom("invalid or duplicate key"));
            }
            out.insert(k, obj.next_value_seed(Budget(self.0))?);
        }
        Ok(Value::Object(out))
    }
}

pub(crate) fn decode(text: &str, limits: Limits) -> Result<Map<String, Value>, PlanError> {
    if text.len() > limits.max_input_bytes.min(Limits::default().max_input_bytes) {
        return Err(PlanError::Limit("input size"));
    }
    let mut decoder = serde_json::Deserializer::from_str(text);
    let mut left = MAX_VALUES;
    let doc = Budget(&mut left).deserialize(&mut decoder).map_err(|_| PlanError::Json)?;
    decoder.end().map_err(|_| PlanError::Json)?;
    let doc = match doc {
        Value::Array(mut a) if a.len() == 1 => a.pop().ok_or(PlanError::NoPlan)?,
        Value::Array(a) if a.len() > 1 => return Err(PlanError::Invalid("expected one statement")),
        v => v,
    };
    match doc {
        Value::Object(m) => Ok(m),
        _ => Err(PlanError::NoPlan),
    }
}
