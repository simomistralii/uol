use serde_json::{json, Value as J};

#[derive(Clone, Debug, PartialEq)]
pub enum Value {
    Null,
    Int(i64),
    Float(f64),
    Bool(bool),
    Str(String),
    List(Vec<Value>),
    Map(Vec<(String, Value)>),
    NodeRef { name: String, chain: String, network: String, urls: Vec<String> },
    /// Opaque handle to a key that lives behind a device boundary. There is no
    /// way to turn one into bytes: see UOL-KEY-001 and UOL-KEY-002.
    KeyHandle { device: String, label: String },
    /// A stream of new blocks or events, read only by a `for` loop: what it
    /// reads and for how long, never the items themselves.
    Stream { spec: J },
}

impl Value {
    pub fn type_name(&self) -> &'static str {
        match self {
            Value::Null => "Null",
            Value::Int(_) => "Int",
            Value::Float(_) => "Float",
            Value::Bool(_) => "Bool",
            Value::Str(_) => "Str",
            Value::List(_) => "List",
            Value::Map(_) => "Map",
            Value::NodeRef { .. } => "Node",
            Value::KeyHandle { .. } => "KeyHandle",
            Value::Stream { .. } => "Stream",
        }
    }

    pub fn truthy(&self) -> bool {
        match self {
            Value::Null => false,
            Value::Bool(b) => *b,
            Value::Int(i) => *i != 0,
            Value::Float(f) => *f != 0.0,
            Value::Str(s) => !s.is_empty(),
            Value::List(l) => !l.is_empty(),
            Value::Map(m) => !m.is_empty(),
            Value::NodeRef { .. } => true,
            Value::KeyHandle { .. } => true,
            Value::Stream { .. } => true,
        }
    }

    pub fn as_str(&self) -> Option<&str> {
        match self {
            Value::Str(s) => Some(s),
            _ => None,
        }
    }

    pub fn get(&self, key: &str) -> Option<&Value> {
        match self {
            Value::Map(entries) => entries.iter().find(|(k, _)| k == key).map(|(_, v)| v),
            _ => None,
        }
    }

    pub fn from_json(v: &J) -> Value {
        match v {
            J::Null => Value::Null,
            J::Bool(b) => Value::Bool(*b),
            J::Number(n) => {
                if let Some(i) = n.as_i64() {
                    Value::Int(i)
                } else {
                    Value::Float(n.as_f64().unwrap_or(0.0))
                }
            }
            J::String(s) => Value::Str(s.clone()),
            J::Array(items) => Value::List(items.iter().map(Value::from_json).collect()),
            J::Object(map) => {
                Value::Map(map.iter().map(|(k, v)| (k.clone(), Value::from_json(v))).collect())
            }
        }
    }

    pub fn to_json(&self) -> J {
        match self {
            Value::Null => J::Null,
            Value::Int(i) => json!(i),
            Value::Float(f) => json!(f),
            Value::Bool(b) => json!(b),
            Value::Str(s) => json!(s),
            Value::List(items) => J::Array(items.iter().map(|v| v.to_json()).collect()),
            Value::Map(entries) => {
                let mut map = serde_json::Map::new();
                for (k, v) in entries {
                    map.insert(k.clone(), v.to_json());
                }
                J::Object(map)
            }
            Value::NodeRef { name, chain, network, urls } => {
                json!({"node": name, "chain": chain, "network": network, "urls": urls})
            }
            // a KeyHandle has no serialisable form; this marker exists so a bug
            // that reaches here is visible rather than silent
            Value::KeyHandle { .. } => json!({"opaque": "keyhandle"}),
            Value::Stream { spec } => json!({"stream": spec}),
        }
    }

    /// Human-facing rendering. Provenance is summarised rather than dumped, so a
    /// printed balance line stays readable while still naming the endpoint that
    /// answered.
    pub fn display(&self) -> String {
        match self {
            Value::Null => "null".to_string(),
            Value::Int(i) => i.to_string(),
            // One number formatting rule for every target: an integral float
            // prints without a fractional part, so `1.5 + 2.5` prints `4` here
            // and `4` in the JavaScript module. `type()` still reports Float,
            // which is the type question and stays separate from how it prints.
            Value::Float(f) => f.to_string(),
            Value::Bool(b) => b.to_string(),
            Value::Str(s) => s.clone(),
            Value::List(items) => {
                let parts: Vec<String> = items.iter().map(|v| v.display()).collect();
                format!("[{}]", parts.join(", "))
            }
            Value::Map(entries) => {
                let mut parts: Vec<String> = Vec::new();
                for (k, v) in entries {
                    if k == "provenance" {
                        continue;
                    }
                    parts.push(format!("{}: {}", k, v.display()));
                }
                let mut out = format!("{{{}}}", parts.join(", "));
                if let Some(Value::Str(src)) = self.get("source") {
                    let tries = match self.get("provenance") {
                        Some(Value::List(l)) => l.len(),
                        _ => 1,
                    };
                    out.push_str(&format!(" via {}", src));
                    if tries > 1 {
                        out.push_str(&format!(" ({} endpoints tried)", tries));
                    }
                }
                out
            }
            Value::NodeRef { name, chain, network, urls } => {
                format!("node {} [{} {}] {}", name, chain, network, urls.join(", "))
            }
            Value::KeyHandle { device, label } => format!("<key-handle {} on {}>", label, device),
            Value::Stream { spec } => format!(
                "<stream of {} from {} node(s), at most {} in {} s>",
                spec["kind"].as_str().unwrap_or("?"),
                spec["targets"].as_array().map(|t| t.len()).unwrap_or(0),
                spec["count"],
                spec["seconds"]
            ),
        }
    }
}
