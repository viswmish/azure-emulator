// SPDX-License-Identifier: CC0-1.0

//! A tiny XML writer (Storage and Service Bus responses) and a forgiving reader for
//! the small request documents Azure SDKs send (block lists, signed identifiers,
//! service properties, ATOM entries).

use crate::util::xml_escape;

#[derive(Default)]
pub struct XmlWriter {
    out: String,
    stack: Vec<String>,
}

impl XmlWriter {
    pub fn new() -> Self {
        XmlWriter { out: "<?xml version=\"1.0\" encoding=\"utf-8\"?>".into(), stack: Vec::new() }
    }

    pub fn open(&mut self, name: &str) -> &mut Self {
        self.out.push('<');
        self.out.push_str(name);
        self.out.push('>');
        self.stack.push(name.to_string());
        self
    }

    pub fn open_attrs(&mut self, name: &str, attrs: &[(&str, &str)]) -> &mut Self {
        self.out.push('<');
        self.out.push_str(name);
        for (k, v) in attrs {
            self.out.push_str(&format!(" {k}=\"{}\"", xml_escape(v)));
        }
        self.out.push('>');
        self.stack.push(name.to_string());
        self
    }

    pub fn close(&mut self) -> &mut Self {
        if let Some(name) = self.stack.pop() {
            self.out.push_str("</");
            self.out.push_str(&name);
            self.out.push('>');
        }
        self
    }

    /// `<name>text</name>`.
    pub fn elem(&mut self, name: &str, text: &str) -> &mut Self {
        self.out.push_str(&format!("<{name}>{}</{name}>", xml_escape(text)));
        self
    }

    /// `<name>text</name>` when present, nothing otherwise.
    pub fn elem_opt(&mut self, name: &str, text: Option<&str>) -> &mut Self {
        if let Some(t) = text {
            self.elem(name, t);
        }
        self
    }

    /// `<name />`.
    pub fn empty(&mut self, name: &str) -> &mut Self {
        self.out.push_str(&format!("<{name} />"));
        self
    }

    pub fn raw(&mut self, xml: &str) -> &mut Self {
        self.out.push_str(xml);
        self
    }

    pub fn finish(mut self) -> String {
        while !self.stack.is_empty() {
            self.close();
        }
        self.out
    }
}

/// A parsed XML element.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct XmlNode {
    pub name: String,
    pub attrs: Vec<(String, String)>,
    pub text: String,
    pub children: Vec<XmlNode>,
}

impl XmlNode {
    /// Local name (namespace prefix removed).
    pub fn local(&self) -> &str {
        self.name.rsplit(':').next().unwrap_or(&self.name)
    }

    pub fn child(&self, local: &str) -> Option<&XmlNode> {
        self.children.iter().find(|c| c.local().eq_ignore_ascii_case(local))
    }

    pub fn children_named<'a>(&'a self, local: &'a str) -> impl Iterator<Item = &'a XmlNode> + 'a {
        self.children.iter().filter(move |c| c.local().eq_ignore_ascii_case(local))
    }

    pub fn child_text(&self, local: &str) -> Option<String> {
        self.child(local).map(|c| c.text.clone())
    }

    /// Depth-first search for a descendant.
    pub fn find(&self, local: &str) -> Option<&XmlNode> {
        for c in &self.children {
            if c.local().eq_ignore_ascii_case(local) {
                return Some(c);
            }
            if let Some(found) = c.find(local) {
                return Some(found);
            }
        }
        None
    }

    pub fn attr(&self, name: &str) -> Option<&str> {
        self.attrs.iter().find(|(k, _)| k == name).map(|(_, v)| v.as_str())
    }

    /// Serialize the element (and its children) back to XML.
    pub fn to_xml(&self) -> String {
        let mut out = String::new();
        self.write_to(&mut out);
        out
    }

    fn write_to(&self, out: &mut String) {
        out.push('<');
        out.push_str(&self.name);
        for (k, v) in &self.attrs {
            out.push_str(&format!(" {k}=\"{}\"", crate::util::xml_escape(v)));
        }
        if self.children.is_empty() && self.text.is_empty() {
            out.push_str(" />");
            return;
        }
        out.push('>');
        out.push_str(&crate::util::xml_escape(&self.text));
        for c in &self.children {
            c.write_to(out);
        }
        out.push_str("</");
        out.push_str(&self.name);
        out.push('>');
    }
}

fn unescape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut rest = s;
    while let Some(i) = rest.find('&') {
        out.push_str(&rest[..i]);
        rest = &rest[i..];
        let Some(end) = rest.find(';') else { break };
        let ent = &rest[1..end];
        let rep = match ent {
            "amp" => Some('&'),
            "lt" => Some('<'),
            "gt" => Some('>'),
            "quot" => Some('"'),
            "apos" => Some('\''),
            e if e.starts_with("#x") => u32::from_str_radix(&e[2..], 16).ok().and_then(char::from_u32),
            e if e.starts_with('#') => e[1..].parse().ok().and_then(char::from_u32),
            _ => None,
        };
        match rep {
            Some(c) => {
                out.push(c);
                rest = &rest[end + 1..];
            }
            None => {
                out.push('&');
                rest = &rest[1..];
            }
        }
    }
    out.push_str(rest);
    out
}

/// Parse a document into its root element. Comments, processing instructions and
/// DOCTYPE are skipped; CDATA is kept as text.
pub fn parse(doc: &str) -> Result<XmlNode, String> {
    let mut stack: Vec<XmlNode> = vec![XmlNode { name: "#document".into(), ..Default::default() }];
    let bytes = doc.trim_start_matches('\u{feff}');
    let mut i = 0;
    let s = bytes;
    while i < s.len() {
        let rest = &s[i..];
        if let Some(stripped) = rest.strip_prefix("<!--") {
            let end = stripped.find("-->").ok_or("unterminated comment")?;
            i += 4 + end + 3;
        } else if let Some(stripped) = rest.strip_prefix("<![CDATA[") {
            let end = stripped.find("]]>").ok_or("unterminated CDATA")?;
            if let Some(top) = stack.last_mut() {
                top.text.push_str(&stripped[..end]);
            }
            i += 9 + end + 3;
        } else if rest.starts_with("<?") || rest.starts_with("<!") {
            let end = rest.find('>').ok_or("unterminated declaration")?;
            i += end + 1;
        } else if let Some(stripped) = rest.strip_prefix("</") {
            let end = stripped.find('>').ok_or("unterminated end tag")?;
            let node = stack.pop().ok_or("unbalanced end tag")?;
            if stack.is_empty() {
                return Err("unbalanced end tag".into());
            }
            let mut node = node;
            if !node.children.is_empty() {
                node.text = node.text.trim().to_string();
            }
            stack.last_mut().expect("document root").children.push(node);
            i += 2 + end + 1;
        } else if rest.starts_with('<') {
            let end = find_tag_end(rest).ok_or("unterminated start tag")?;
            let inner = &rest[1..end];
            let self_closing = inner.ends_with('/');
            let inner = inner.trim_end_matches('/');
            let (name, attrs) = parse_tag(inner);
            let node = XmlNode { name, attrs, ..Default::default() };
            if self_closing {
                stack.last_mut().expect("document root").children.push(node);
            } else {
                stack.push(node);
            }
            i += end + 1;
        } else {
            let end = rest.find('<').unwrap_or(rest.len());
            if let Some(top) = stack.last_mut() {
                top.text.push_str(&unescape(&rest[..end]));
            }
            i += end;
        }
    }
    if stack.len() != 1 {
        return Err("unclosed element".into());
    }
    let mut root = stack.pop().expect("document root");
    root.children.pop().ok_or_else(|| "empty document".to_string())
}

fn find_tag_end(s: &str) -> Option<usize> {
    let mut quote: Option<char> = None;
    for (i, c) in s.char_indices() {
        match (quote, c) {
            (None, '"') | (None, '\'') => quote = Some(c),
            (Some(q), c) if c == q => quote = None,
            (None, '>') => return Some(i),
            _ => {}
        }
    }
    None
}

fn parse_tag(inner: &str) -> (String, Vec<(String, String)>) {
    let inner = inner.trim();
    let name_end = inner.find(char::is_whitespace).unwrap_or(inner.len());
    let name = inner[..name_end].to_string();
    let mut attrs = Vec::new();
    let mut rest = inner[name_end..].trim();
    while let Some(eq) = rest.find('=') {
        let key = rest[..eq].trim().to_string();
        let after = rest[eq + 1..].trim_start();
        let Some(q) = after.chars().next() else { break };
        if q != '"' && q != '\'' {
            break;
        }
        let Some(close) = after[1..].find(q) else { break };
        attrs.push((key, unescape(&after[1..1 + close])));
        rest = after[close + 2..].trim_start();
    }
    (name, attrs)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_block_list() {
        let doc = r#"<?xml version="1.0" encoding="utf-8"?><BlockList><Latest>QUFB</Latest><Uncommitted>QkJC</Uncommitted></BlockList>"#;
        let root = parse(doc).unwrap();
        assert_eq!(root.name, "BlockList");
        assert_eq!(root.children.len(), 2);
        assert_eq!(root.child_text("Latest").unwrap(), "QUFB");
    }

    #[test]
    fn writer() {
        let mut w = XmlWriter::new();
        w.open("A").elem("B", "x<y").empty("C");
        assert!(w.finish().ends_with("<A><B>x&lt;y</B><C /></A>"));
    }

    #[test]
    fn attrs_and_entities() {
        let root = parse(r#"<a x="1 &amp; 2"><b/>t&#65;</a>"#).unwrap();
        assert_eq!(root.attr("x"), Some("1 & 2"));
        assert_eq!(root.text.trim(), "tA");
    }
}
