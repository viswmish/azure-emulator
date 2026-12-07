// SPDX-License-Identifier: CC0-1.0

//! The ATOM documents of the Service Bus management API: entity descriptions,
//! rules, feeds and errors, written the way the service writes them and read
//! leniently.

use crate::filter::{Correlation, Filter, Rule};
use crate::store::{settings, Desc, Entity, Kind, Namespace};
use amqp::Value;
use emulator_server::util::xml_escape;
use emulator_server::xml::XmlNode;
use std::collections::BTreeMap;

const SB_NS: &str = "http://schemas.microsoft.com/netservices/2010/10/servicebus/connect";
const XSI: &str = "http://www.w3.org/2001/XMLSchema-instance";

pub fn time(ms: i64) -> String {
    chrono::DateTime::from_timestamp_millis(ms).unwrap_or_default().format("%Y-%m-%dT%H:%M:%S%.3f0000Z").to_string()
}

fn elem(out: &mut String, name: &str, text: &str) {
    if text.is_empty() {
        out.push_str(&format!("<{name}/>"));
    } else {
        out.push_str(&format!("<{name}>{}</{name}>", xml_escape(text)));
    }
}

fn count_details(e: &Entity, out: &mut String) {
    out.push_str(r#"<CountDetails xmlns:d2p1="http://schemas.microsoft.com/netservices/2011/06/servicebus">"#);
    for (k, v) in [
        ("ActiveMessageCount", e.store.active_count()),
        ("DeadLetterMessageCount", e.store.dlq.len()),
        ("ScheduledMessageCount", e.store.scheduled_count()),
        ("TransferMessageCount", 0),
        ("TransferDeadLetterMessageCount", 0),
    ] {
        out.push_str(&format!("<d2p1:{k}>{v}</d2p1:{k}>"));
    }
    out.push_str("</CountDetails>");
}

/// The `<QueueDescription>` / `<TopicDescription>` / `<SubscriptionDescription>` body.
pub fn description(e: &Entity, sub_count: usize) -> String {
    let tag = match e.kind {
        Kind::Queue => "QueueDescription",
        Kind::Topic => "TopicDescription",
        Kind::Subscription => "SubscriptionDescription",
    };
    let mut out = format!(r#"<{tag} xmlns="{SB_NS}" xmlns:i="{XSI}">"#);
    let message_count = e.store.active.len() + e.store.dlq.len();
    let order: &[&str] = match e.kind {
        Kind::Queue => &[
            "LockDuration", "MaxSizeInMegabytes", "RequiresDuplicateDetection", "RequiresSession", "DefaultMessageTimeToLive", "DeadLetteringOnMessageExpiration",
            "DuplicateDetectionHistoryTimeWindow", "MaxDeliveryCount", "EnableBatchedOperations", "@SizeInBytes", "@MessageCount", "IsAnonymousAccessible", "@AuthorizationRules",
            "Status", "ForwardTo", "UserMetadata", "@CreatedAt", "@UpdatedAt", "@AccessedAt", "SupportOrdering", "@CountDetails", "AutoDeleteOnIdle", "EnablePartitioning",
            "@EntityAvailabilityStatus", "EnableExpress", "ForwardDeadLetteredMessagesTo", "MaxMessageSizeInKilobytes",
        ],
        Kind::Topic => &[
            "DefaultMessageTimeToLive", "MaxSizeInMegabytes", "RequiresDuplicateDetection", "DuplicateDetectionHistoryTimeWindow", "EnableBatchedOperations", "@SizeInBytes",
            "FilteringMessagesBeforePublishing", "IsAnonymousAccessible", "@AuthorizationRules", "Status", "UserMetadata", "@CreatedAt", "@UpdatedAt", "@AccessedAt",
            "SupportOrdering", "@CountDetails", "@SubscriptionCount", "AutoDeleteOnIdle", "EnablePartitioning", "@EntityAvailabilityStatus", "EnableSubscriptionPartitioning",
            "EnableExpress", "MaxMessageSizeInKilobytes",
        ],
        Kind::Subscription => &[
            "LockDuration", "RequiresSession", "DefaultMessageTimeToLive", "DeadLetteringOnMessageExpiration", "DeadLetteringOnFilterEvaluationExceptions", "@MessageCount",
            "MaxDeliveryCount", "EnableBatchedOperations", "Status", "ForwardTo", "@CreatedAt", "@UpdatedAt", "@AccessedAt", "@CountDetails", "UserMetadata",
            "ForwardDeadLetteredMessagesTo", "AutoDeleteOnIdle", "@EntityAvailabilityStatus",
        ],
    };
    for name in order {
        match *name {
            "@SizeInBytes" => elem(&mut out, "SizeInBytes", &e.store.size_bytes().to_string()),
            "@MessageCount" => elem(&mut out, "MessageCount", &message_count.to_string()),
            "@AuthorizationRules" => out.push_str("<AuthorizationRules/>"),
            "@CreatedAt" => elem(&mut out, "CreatedAt", &time(e.created)),
            "@UpdatedAt" => elem(&mut out, "UpdatedAt", &time(e.updated)),
            "@AccessedAt" => elem(&mut out, "AccessedAt", &time(e.accessed)),
            "@CountDetails" => count_details(e, &mut out),
            "@SubscriptionCount" => elem(&mut out, "SubscriptionCount", &sub_count.to_string()),
            "@EntityAvailabilityStatus" => elem(&mut out, "EntityAvailabilityStatus", "Available"),
            n => {
                let v = e.desc.get(n);
                // Optional strings are left out when empty, as the service does.
                if v.is_empty() && matches!(n, "ForwardTo" | "ForwardDeadLetteredMessagesTo" | "UserMetadata") {
                    continue;
                }
                elem(&mut out, n, v);
            }
        }
    }
    out.push_str(&format!("</{tag}>"));
    out
}

fn filter_xml(f: &Filter) -> String {
    match f {
        Filter::True => r#"<Filter i:type="TrueFilter"><SqlExpression>1=1</SqlExpression><CompatibilityLevel>20</CompatibilityLevel></Filter>"#.into(),
        Filter::False => r#"<Filter i:type="FalseFilter"><SqlExpression>1=0</SqlExpression><CompatibilityLevel>20</CompatibilityLevel></Filter>"#.into(),
        Filter::Sql(e) => format!(r#"<Filter i:type="SqlFilter"><SqlExpression>{}</SqlExpression><CompatibilityLevel>20</CompatibilityLevel></Filter>"#, xml_escape(e)),
        Filter::Correlation(c) => {
            let mut out = String::from(r#"<Filter i:type="CorrelationFilter">"#);
            for (n, v) in [
                ("CorrelationId", &c.correlation_id),
                ("MessageId", &c.message_id),
                ("To", &c.to),
                ("ReplyTo", &c.reply_to),
                ("Label", &c.subject),
                ("SessionId", &c.session_id),
                ("ReplyToSessionId", &c.reply_to_session_id),
                ("ContentType", &c.content_type),
            ] {
                if let Some(v) = v {
                    elem(&mut out, n, v);
                }
            }
            out.push_str("<Properties>");
            for (k, v) in &c.properties {
                let (ty, text) = match v {
                    Value::Bool(b) => ("boolean", b.to_string()),
                    Value::Double(f) => ("double", f.to_string()),
                    Value::Float(f) => ("double", f.to_string()),
                    Value::Long(i) => ("long", i.to_string()),
                    Value::Int(i) => ("int", i.to_string()),
                    Value::Timestamp(t) => ("dateTime", time(*t)),
                    other => ("string", other.as_str().map(str::to_string).unwrap_or_else(|| format!("{other:?}"))),
                };
                out.push_str(&format!(
                    r#"<KeyValueOfstringanyType><Key>{}</Key><Value i:type="d6p1:{ty}" xmlns:d6p1="http://www.w3.org/2001/XMLSchema">{}</Value></KeyValueOfstringanyType>"#,
                    xml_escape(k),
                    xml_escape(&text)
                ));
            }
            out.push_str("</Properties></Filter>");
            out
        }
    }
}

pub fn rule_description(r: &Rule) -> String {
    let action = match &r.action {
        Some(a) => format!(r#"<Action i:type="SqlRuleAction"><SqlExpression>{}</SqlExpression><CompatibilityLevel>20</CompatibilityLevel></Action>"#, xml_escape(a)),
        None => r#"<Action i:type="EmptyRuleAction"/>"#.into(),
    };
    format!(r#"<RuleDescription xmlns="{SB_NS}" xmlns:i="{XSI}">{}{action}<CreatedAt>{}</CreatedAt><Name>{}</Name></RuleDescription>"#, filter_xml(&r.filter), time(r.created), xml_escape(&r.name))
}

pub fn namespace_info(ns: &Namespace) -> String {
    format!(
        r#"<NamespaceInfo xmlns="{SB_NS}" xmlns:i="{XSI}"><CreatedTime>{}</CreatedTime><MessagingSKU>Standard</MessagingSKU><ModifiedTime>{}</ModifiedTime><Name>{}</Name><NamespaceType>Messaging</NamespaceType></NamespaceInfo>"#,
        time(ns.created),
        time(ns.updated),
        xml_escape(&ns.name)
    )
}

/// An `<entry>` wrapping a description.
pub fn entry(base: &str, path: &str, title: &str, created: i64, updated: i64, author: &str, content: &str) -> String {
    let url = format!("{base}/{path}?api-version=2021-05");
    format!(
        r#"<entry xmlns="http://www.w3.org/2005/Atom"><id>{u}</id><title type="text">{t}</title><published>{p}</published><updated>{up}</updated><author><name>{a}</name></author><link rel="self" href="{u}"/><content type="application/xml">{content}</content></entry>"#,
        u = xml_escape(&url),
        t = xml_escape(title),
        p = time(created),
        up = time(updated),
        a = xml_escape(author),
    )
}

pub fn feed(base: &str, path: &str, title: &str, entries: &[String]) -> String {
    let url = format!("{base}/{path}?api-version=2021-05");
    let mut out = format!(
        r#"<?xml version="1.0" encoding="utf-8"?><feed xmlns="http://www.w3.org/2005/Atom"><title type="text">{}</title><id>{}</id><updated>{}</updated><link rel="self" href="{}"/>"#,
        xml_escape(title),
        xml_escape(&url),
        time(crate::store::now()),
        xml_escape(&url)
    );
    for e in entries {
        // Entries inside a feed carry no XML declaration.
        out.push_str(e);
    }
    out.push_str("</feed>");
    out
}

/// What the service returns for an entity that does not exist: an empty feed.
pub fn empty_feed() -> String {
    format!(
        r#"<?xml version="1.0" encoding="utf-8"?><feed xmlns="http://www.w3.org/2005/Atom"><title type="text">Publicly Listed Services</title><subtitle type="text">This is the list of publicly-listed services currently available.</subtitle><id>uuid:{}</id><updated>{}</updated><generator>Microsoft® Service Bus</generator></feed>"#,
        uuid::Uuid::new_v4(),
        time(crate::store::now())
    )
}

pub fn error(code: u16, detail: &str) -> String {
    format!("<Error><Code>{code}</Code><Detail>{}</Detail></Error>", xml_escape(detail))
}

/// The description element inside an `<entry><content>`.
pub fn find_description<'a>(doc: &'a XmlNode, tag: &str) -> Option<&'a XmlNode> {
    if doc.local().eq_ignore_ascii_case(tag) {
        return Some(doc);
    }
    doc.find(tag)
}

/// Simple settings from a description element.
pub fn settings_of(node: &XmlNode, kind: Kind) -> BTreeMap<String, String> {
    node.children
        .iter()
        .filter(|c| settings(kind).iter().any(|(n, _)| n.eq_ignore_ascii_case(c.local())))
        .map(|c| (c.local().to_string(), c.text.trim().to_string()))
        .collect()
}

fn type_attr(n: &XmlNode) -> String {
    n.attrs.iter().find(|(k, _)| k == "type" || k.ends_with(":type")).map(|(_, v)| v.rsplit(':').next().unwrap_or(v).to_string()).unwrap_or_default()
}

fn typed_value(n: &XmlNode) -> Value {
    let t = n.text.trim().to_string();
    match type_attr(n).to_ascii_lowercase().as_str() {
        "boolean" => Value::Bool(t.eq_ignore_ascii_case("true")),
        "int" | "short" | "byte" => t.parse().map(Value::Int).unwrap_or(Value::String(t)),
        "long" => t.parse().map(Value::Long).unwrap_or(Value::String(t)),
        "double" | "float" | "decimal" => t.parse().map(Value::Double).unwrap_or(Value::String(t)),
        "datetime" => emulator_server::util::parse_iso8601(&t).map(|d| Value::Timestamp(d.timestamp_millis())).unwrap_or(Value::String(t)),
        _ => Value::String(t),
    }
}

/// A rule from a `<RuleDescription>` (also the `DefaultRuleDescription` of a subscription).
pub fn rule_from_xml(node: &XmlNode, name: &str) -> Result<Rule, String> {
    let filter = match node.child("Filter") {
        None => Filter::True,
        Some(f) => {
            let opt = |k: &str| f.child_text(k).map(|s| s.trim().to_string()).filter(|s| !s.is_empty());
            match type_attr(f).as_str() {
                "TrueFilter" => Filter::True,
                "FalseFilter" => Filter::False,
                "CorrelationFilter" => Filter::Correlation(Correlation {
                    correlation_id: opt("CorrelationId"),
                    message_id: opt("MessageId"),
                    to: opt("To"),
                    reply_to: opt("ReplyTo"),
                    subject: opt("Label"),
                    session_id: opt("SessionId"),
                    reply_to_session_id: opt("ReplyToSessionId"),
                    content_type: opt("ContentType"),
                    properties: f
                        .child("Properties")
                        .map(|p| p.children.iter().filter_map(|kv| Some((kv.child_text("Key")?, typed_value(kv.child("Value")?)))).collect())
                        .unwrap_or_default(),
                }),
                _ => {
                    let e = opt("SqlExpression").unwrap_or_else(|| "1=1".into());
                    if e == "1=1" {
                        Filter::True
                    } else {
                        Filter::Sql(e)
                    }
                }
            }
        }
    };
    let action = node.child("Action").filter(|a| type_attr(a) == "SqlRuleAction").and_then(|a| a.child_text("SqlExpression")).map(|s| s.trim().to_string()).filter(|s| !s.is_empty());
    let name = node.child_text("Name").map(|s| s.trim().to_string()).filter(|s| !s.is_empty()).unwrap_or_else(|| name.to_string());
    let rule = Rule { name, filter, action, created: crate::store::now() };
    rule.validate()?;
    Ok(rule)
}

pub fn merge_desc(desc: &mut Desc, kind: Kind, node: &XmlNode, creating: bool) -> Result<(), crate::store::SbError> {
    desc.merge(kind, &settings_of(node, kind), creating)
}
