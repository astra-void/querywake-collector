//! PostgreSQL 15+ CSV and the explicitly documented verbose stderr profile.
//! Convert to the existing native projector; none of these fields leave on wire.
use querywake_protocol::observability::NativeLogFormat;
use serde_json::{Value, json};

pub(super) fn frame(data: &[u8], format: NativeLogFormat) -> Option<&[u8]> {
    match format {
        NativeLogFormat::Jsonlog => {
            let n = data.iter().position(|b| *b == b'\n').map(|n| n.saturating_add(1)).unwrap_or(data.len());
            data.get(..n)
        }
        NativeLogFormat::Csvlog => csv_end(data).and_then(|n| data.get(..n)),
        NativeLogFormat::Text => {
            let first = data.iter().position(|b| *b == b'\n')?.saturating_add(1);
            let header = std::str::from_utf8(data.get(..first)?).ok().and_then(text_header);
            if header.is_none() {
                return data.get(..first);
            }
            let mut end = first;
            for line in data.get(first..)?.split_inclusive(|b| *b == b'\n') {
                if !line.ends_with(b"\n") {
                    return None;
                }
                let text = std::str::from_utf8(line).ok();
                if text.and_then(text_header).is_some() {
                    // A full following header completes the unsupported prior one.
                    return data.get(..end);
                }
                end = end.saturating_add(line.len());
                if text.and_then(prefix).is_some_and(|(_, body)| body.starts_with("LOCATION:  ")) {
                    return data.get(..end);
                }
            }
            None
        }
    }
}

// CSV records can contain embedded LF and escaped quotes. Only a newline
// outside a quoted field is a checkpoint boundary. Unknown framing stalls.
fn csv_end(data: &[u8]) -> Option<usize> {
    let mut bytes = data.iter().copied().enumerate().peekable();
    let mut quoted = false;
    let mut start = true;
    while let Some((i, b)) = bytes.next() {
        if quoted {
            if b == b'"' {
                if bytes.peek().is_some_and(|(_, v)| *v == b'"') {
                    bytes.next();
                } else {
                    quoted = false;
                }
            }
        } else {
            match b {
                b'\n' => return Some(i.saturating_add(1)),
                b'"' if start => {
                    quoted = true;
                    start = false;
                }
                b',' => start = true,
                _ => start = false,
            }
        }
    }
    None
}

fn csv_fields(raw: &str) -> Option<Vec<String>> {
    let mut fields = Vec::new();
    let mut chars = raw.trim_end_matches(['\r', '\n']).chars().peekable();
    loop {
        let mut out = String::new();
        if chars.peek() == Some(&'"') {
            chars.next();
            loop {
                let c = chars.next()?;
                if c == '"' {
                    if chars.peek() == Some(&'"') {
                        chars.next();
                    } else {
                        break;
                    }
                }
                out.push(c);
            }
        } else {
            while let Some(c) = chars.next_if(|c| *c != ',') {
                if matches!(c, '"' | '\n' | '\r') {
                    return None;
                }
                out.push(c);
            }
        }
        fields.push(out);
        match chars.next() {
            None => return Some(fields),
            Some(',') if fields.len() < 26 => (),
            _ => return None,
        }
    }
}

fn location(text: &str) -> Option<(&str, &str)> {
    let (function, tail) = text.trim_end().split_once(", ")?;
    let (file, line) = tail.rsplit_once(':')?;
    line.parse::<u32>().ok()?;
    Some((function, file))
}

fn csv(raw: &str) -> Option<Value> {
    let f = csv_fields(raw)?;
    let [
        at,
        _,
        db,
        pid,
        _,
        session,
        seq,
        _,
        started,
        _,
        _,
        severity,
        state,
        message,
        detail,
        _,
        _,
        _,
        _,
        _,
        _,
        loc,
        app,
        backend,
        _,
        query,
    ] = f.as_slice()
    else {
        return None;
    };
    let (function, file) = location(loc)?;
    Some(json!({"timestamp":at,"session_start":started,"session_id":session,"pid":pid.parse::<u32>().ok()?,
        "line_num":seq.parse::<u64>().ok()?,"dbname":db,"application_name":app,"backend_type":backend,"file_name":file,
        "func_name":function,"state_code":state,"error_severity":severity,"message":message,"detail":detail,
        "query_id":query.parse::<i64>().ok()}))
}

fn prefix(line: &str) -> Option<([&str; 9], &str)> {
    let mut fields = line.trim_end_matches(['\r', '\n']).splitn(10, '|');
    let p = [
        fields.next()?,
        fields.next()?,
        fields.next()?,
        fields.next()?,
        fields.next()?,
        fields.next()?,
        fields.next()?,
        fields.next()?,
        fields.next()?,
    ];
    // Embedded PG message newlines start with a tab; never interpret them as prefixes.
    if !p[0].as_bytes().first().is_some_and(u8::is_ascii_digit)
        || p[1].len() > 32
        || p[3].parse::<u32>().is_err()
        || p[4].parse::<u64>().is_err()
        || [p[5], p[6], p[7], p[8]].iter().any(|f| !f.bytes().all(|b| b.is_ascii_graphic() || b == b' '))
    {
        return None;
    }
    Some((p, fields.next()?))
}

fn text_header(line: &str) -> Option<([&str; 9], &str, &str)> {
    let (fields, body) = prefix(line)?;
    let (severity, rest) = body.split_once(":  ")?;
    let (state, message) = rest.split_once(": ")?;
    if !matches!(severity, "LOG" | "INFO" | "NOTICE" | "WARNING" | "ERROR" | "FATAL" | "PANIC" | "DEBUG")
        || state != fields[8]
        || state.len() != 5
        || !state.bytes().all(|b| b.is_ascii_uppercase() || b.is_ascii_digit())
    {
        return None;
    }
    Some((fields, severity, message))
}

fn text(raw: &str) -> Option<Value> {
    let mut lines = raw.lines();
    let ([at, session, started, pid, seq, db, backend, app, state], severity, message) = text_header(lines.next()?)?;
    let mut prior = seq.parse::<u64>().ok()?;
    let mut loc = None;
    for line in lines {
        if line.starts_with('\t') {
            continue;
        }
        let ([a, s, t, p, q, d, b, ap, e], body) = prefix(line)?;
        let next = q.parse::<u64>().ok()?;
        if [a, s, t, p, d, b, ap, e] != [at, session, started, pid, db, backend, app, state] || next != prior.checked_add(1)? {
            return None;
        }
        prior = next;
        if let Some(l) = body.strip_prefix("LOCATION:  ") {
            loc = location(l);
            break;
        }
        if !["DETAIL:  ", "HINT:  ", "QUERY:  ", "CONTEXT:  "].iter().any(|prefix| body.starts_with(prefix)) {
            return None;
        }
    }
    let (function, file) = loc?;
    // The text profile intentionally has no query identifier or deadlock graph.
    Some(json!({"timestamp":at,"session_start":started,"session_id":session,"pid":pid.parse::<u32>().ok()?,
        "line_num":seq.parse::<u64>().ok()?,"dbname":db,"application_name":app,"backend_type":backend,"file_name":file,
        "func_name":function,"state_code":state,"error_severity":severity,"message":message}))
}

pub(super) fn json_projection(data: &[u8], format: NativeLogFormat) -> Option<Vec<u8>> {
    let raw = std::str::from_utf8(data).ok()?;
    let v = match format {
        NativeLogFormat::Csvlog => csv(raw)?,
        NativeLogFormat::Text => text(raw)?,
        NativeLogFormat::Jsonlog => return None,
    };
    serde_json::to_vec(&v).ok()
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    #[test]
    fn csv_framing_and_quoting() {
        let rows = b"start,\"one\n\"\"quoted\"\"\",end\nnext,x,y\n";
        let first = frame(rows, NativeLogFormat::Csvlog).unwrap();
        let fields = csv_fields(std::str::from_utf8(first).unwrap()).unwrap();
        assert_eq!(fields, ["start", "one\n\"quoted\"", "end"]);
        assert!(frame(b"partial,\"value\n", NativeLogFormat::Csvlog).is_none());
    }

    #[test]
    fn text_needs_a_matching_location_not_a_continuation() {
        let head = "2026-01-01 00:01:20.001 UTC|6955b93c.a|2026-01-01 00:01:00 UTC|10|1|db|client backend|api|00000|LOG:  00000: duration: 2.034 ms  statement: private\n";
        let loc = "2026-01-01 00:01:20.001 UTC|6955b93c.a|2026-01-01 00:01:00 UTC|10|2|db|client backend|api|00000|LOCATION:  exec_simple_query, postgres.c:42\n";
        assert!(frame(head.as_bytes(), NativeLogFormat::Text).is_none());
        assert!(text(&format!("{head}\t{loc}")).is_none());
        assert!(text(&format!("{head}{}", loc.replace("|10|", "|11|"))).is_none());
        assert_eq!(text(&format!("{head}{loc}")).unwrap()["func_name"], "exec_simple_query");
    }
}
