//! Texts with placeholders. This is the part of Go's `text/template` that
//! makes sense in a DNS record or an error text: fields, functions, pipelines
//! and conditions, but no loops or variables.

use std::iter::Peekable;
use std::str::Chars;
use std::vec::IntoIter;

use anyhow::{Context as _, bail, ensure};
use hickory_proto::op::Message;

use crate::lists::Found;

#[derive(Debug, Clone)]
pub struct Template(Vec<Node>);

/// What a text can refer to.
#[derive(Debug, Default)]
pub struct Input {
    id: u16,
    question: String,
    class: String,
    record_type: String,
    blocklist: String,
    rule: String,
}

impl Input {
    pub fn new(query: &Message, found: Option<&Found>) -> Self {
        let mut input = Self {
            id: query.metadata.id,
            ..Self::default()
        };
        if let Some(question) = query.queries.first() {
            input.question = question.name().to_ascii();
            input.class = question.query_class().to_string();
            input.record_type = question.query_type().to_string();
        }
        if let Some(found) = found {
            input.blocklist.clone_from(&found.list);
            input.rule.clone_from(&found.rule);
        }
        input
    }
}

#[derive(Debug, Clone)]
enum Node {
    Text(String),
    Value(Expression),
    /// The first branch with a true condition, or else the nodes at the end.
    If(Vec<(Expression, Vec<Node>)>, Vec<Node>),
}

#[derive(Debug, Clone)]
enum Expression {
    Literal(Value),
    Field(Field),
    Call(Function, Vec<Expression>),
}

#[derive(Debug, Clone, Copy)]
enum Field {
    Id,
    Question,
    Class,
    Type,
    Blocklist,
    Rule,
}

#[derive(Debug, Clone, Copy)]
enum Function {
    ReplaceAll,
    TrimPrefix,
    TrimSuffix,
    Split,
    Join,
    Index,
    Len,
    Eq,
    Ne,
    And,
    Or,
    Not,
}

impl Function {
    /// The function with the number of arguments that it takes.
    fn find(name: &str) -> Option<(Self, std::ops::RangeInclusive<usize>)> {
        Some(match name {
            "replaceAll" => (Self::ReplaceAll, 3..=3),
            "trimPrefix" => (Self::TrimPrefix, 2..=2),
            "trimSuffix" => (Self::TrimSuffix, 2..=2),
            "split" => (Self::Split, 2..=2),
            "join" => (Self::Join, 2..=2),
            "index" => (Self::Index, 2..=2),
            "len" => (Self::Len, 1..=1),
            "eq" => (Self::Eq, 2..=usize::MAX),
            "ne" => (Self::Ne, 2..=2),
            "and" => (Self::And, 1..=usize::MAX),
            "or" => (Self::Or, 1..=usize::MAX),
            "not" => (Self::Not, 1..=1),
            _ => return None,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Value {
    Text(String),
    Number(i64),
    Bool(bool),
    List(Vec<String>),
}

impl Value {
    fn is_true(&self) -> bool {
        match self {
            Self::Text(text) => !text.is_empty(),
            Self::Number(number) => *number != 0,
            Self::Bool(value) => *value,
            Self::List(list) => !list.is_empty(),
        }
    }

    fn text(self) -> anyhow::Result<String> {
        match self {
            Self::Text(text) => Ok(text),
            other => bail!("{other:?} is not a text"),
        }
    }

    fn list(self) -> anyhow::Result<Vec<String>> {
        match self {
            Self::List(list) => Ok(list),
            other => bail!("{other:?} is not a list"),
        }
    }
}

impl std::fmt::Display for Value {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Text(text) => f.write_str(text),
            Self::Number(number) => number.fmt(f),
            Self::Bool(value) => value.fmt(f),
            Self::List(list) => write!(f, "[{}]", list.join(" ")),
        }
    }
}

impl Template {
    pub fn parse(text: &str) -> anyhow::Result<Self> {
        let mut parts = split(text)?.into_iter().peekable();
        let nodes = nodes(&mut parts)?;
        match parts.next() {
            None => Ok(Self(nodes)),
            Some(_) => bail!("else or end without if"),
        }
    }

    pub fn render(&self, input: &Input) -> anyhow::Result<String> {
        let mut output = String::new();
        render(&self.0, input, &mut output)?;
        Ok(output)
    }
}

fn render(nodes: &[Node], input: &Input, output: &mut String) -> anyhow::Result<()> {
    for node in nodes {
        match node {
            Node::Text(text) => output.push_str(text),
            Node::Value(expression) => *output += &evaluate(expression, input)?.to_string(),
            Node::If(branches, otherwise) => {
                let mut chosen = otherwise;
                for (condition, nodes) in branches {
                    if evaluate(condition, input)?.is_true() {
                        chosen = nodes;
                        break;
                    }
                }
                render(chosen, input, output)?;
            }
        }
    }
    Ok(())
}

fn evaluate(expression: &Expression, input: &Input) -> anyhow::Result<Value> {
    let (function, arguments) = match expression {
        Expression::Literal(value) => return Ok(value.clone()),
        Expression::Field(field) => {
            return Ok(Value::Text(match field {
                Field::Id => return Ok(Value::Number(input.id.into())),
                Field::Question => input.question.clone(),
                Field::Class => input.class.clone(),
                Field::Type => input.record_type.clone(),
                Field::Blocklist => input.blocklist.clone(),
                Field::Rule => input.rule.clone(),
            }));
        }
        Expression::Call(function, arguments) => (function, arguments),
    };
    let mut values = Vec::new();
    for argument in arguments {
        let value = evaluate(argument, input)?;
        // The rest may only be valid if this one doesn't decide already.
        let decides = match function {
            Function::And => !value.is_true(),
            Function::Or => value.is_true(),
            _ => false,
        };
        if decides {
            return Ok(value);
        }
        values.push(value);
    }
    let mut values = values.into_iter();
    // The parser has checked the number of arguments.
    let mut next = || values.next().context("missing argument");
    Ok(match function {
        Function::ReplaceAll => {
            let (text, from, to) = (next()?.text()?, next()?.text()?, next()?.text()?);
            Value::Text(text.replace(&from, &to))
        }
        Function::TrimPrefix => {
            let (text, prefix) = (next()?.text()?, next()?.text()?);
            Value::Text(text.strip_prefix(&prefix).unwrap_or(&text).to_owned())
        }
        Function::TrimSuffix => {
            let (text, suffix) = (next()?.text()?, next()?.text()?);
            Value::Text(text.strip_suffix(&suffix).unwrap_or(&text).to_owned())
        }
        Function::Split => {
            let (text, separator) = (next()?.text()?, next()?.text()?);
            Value::List(if separator.is_empty() {
                text.chars().map(String::from).collect()
            } else {
                text.split(&separator).map(String::from).collect()
            })
        }
        Function::Join => {
            let (list, separator) = (next()?.list()?, next()?.text()?);
            Value::Text(list.join(&separator))
        }
        Function::Index => {
            let (list, index) = (next()?.list()?, next()?);
            let Value::Number(index) = index else {
                bail!("{index:?} is not a number");
            };
            let item = usize::try_from(index).ok().and_then(|i| list.get(i));
            Value::Text(item.context("index out of range")?.clone())
        }
        Function::Len => Value::Number(match next()? {
            Value::Text(text) => text.len() as i64,
            Value::List(list) => list.len() as i64,
            other => bail!("{other:?} has no length"),
        }),
        Function::Eq => {
            let first = next()?;
            Value::Bool(values.any(|value| value == first))
        }
        Function::Ne => Value::Bool(next()? != next()?),
        Function::Not => Value::Bool(!next()?.is_true()),
        Function::And | Function::Or => values.next_back().context("missing argument")?,
    })
}

enum Part {
    Text(String),
    Action(Vec<Token>),
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Token {
    Word(String),
    Field(String),
    Text(String),
    Number(i64),
    Open,
    Close,
    Pipe,
}

/// Separates the text from what is between `{{` and `}}`.
fn split(mut text: &str) -> anyhow::Result<Vec<Part>> {
    let mut parts = Vec::new();
    let mut trim = false;
    while let Some((before, rest)) = text.split_once("{{") {
        let trim_before = rest.starts_with("- ");
        let mut before = if trim { before.trim_start() } else { before };
        if trim_before {
            before = before.trim_end();
        }
        parts.push(Part::Text(before.to_owned()));
        let rest = if trim_before { &rest[1..] } else { rest };
        let mut chars = rest.chars();
        let tokens;
        (tokens, trim) = tokenize(&mut chars)?;
        if !tokens.is_empty() {
            parts.push(Part::Action(tokens));
        }
        text = chars.as_str();
    }
    let rest = if trim { text.trim_start() } else { text };
    parts.push(Part::Text(rest.to_owned()));
    Ok(parts)
}

/// The tokens up to `}}`, and whether to remove the white space after it.
fn tokenize(chars: &mut Chars<'_>) -> anyhow::Result<(Vec<Token>, bool)> {
    let is_word = |c: char| c.is_alphanumeric() || c == '_';
    let mut tokens = Vec::new();
    loop {
        let rest = chars.as_str();
        for (end, trim) in [("}}", false), ("-}}", true)] {
            if let Some(rest) = rest.strip_prefix(end) {
                *chars = rest.chars();
                return Ok((tokens, trim));
            }
        }
        if let Some(comment) = rest.strip_prefix("/*") {
            let (_, rest) = comment.split_once("*/").context("comment without end")?;
            *chars = rest.chars();
            continue;
        }
        let Some(c) = chars.next() else {
            bail!("{{{{ without }}}}");
        };
        let mut take_word = |start: &str| {
            let rest = chars.as_str();
            let end = rest.find(|c| !is_word(c)).unwrap_or(rest.len());
            *chars = rest[end..].chars();
            format!("{start}{}", &rest[..end])
        };
        tokens.push(match c {
            c if c.is_whitespace() => continue,
            '(' => Token::Open,
            ')' => Token::Close,
            '|' => Token::Pipe,
            '.' => Token::Field(take_word("")),
            '`' => {
                let (text, rest) = rest[1..].split_once('`').context("text without end")?;
                *chars = rest.chars();
                Token::Text(text.to_owned())
            }
            '"' => Token::Text(quoted(chars)?),
            '0'..='9' | '-' => {
                let number = take_word(c.encode_utf8(&mut [0; 4]));
                Token::Number(number.parse().with_context(|| format!("{number:?}"))?)
            }
            c if is_word(c) => Token::Word(take_word(c.encode_utf8(&mut [0; 4]))),
            c => bail!("unexpected {c:?}"),
        });
    }
}

fn quoted(chars: &mut Chars<'_>) -> anyhow::Result<String> {
    let mut text = String::new();
    loop {
        match chars.next().context("text without end")? {
            '"' => return Ok(text),
            '\\' => text.push(match chars.next().context("text without end")? {
                'n' => '\n',
                't' => '\t',
                c @ ('"' | '\\') => c,
                c => bail!("unsupported escape \\{c}"),
            }),
            c => text.push(c),
        }
    }
}

type Parts = Peekable<IntoIter<Part>>;

/// Everything up to the end, or up to an `else` or `end`.
fn nodes(parts: &mut Parts) -> anyhow::Result<Vec<Node>> {
    let is_word = |token: Option<&Token>, expected: &str| matches!(token, Some(Token::Word(word)) if word == expected);
    let mut nodes = Vec::new();
    while let Some(part) = parts.next_if(|part| match part {
        Part::Text(_) => true,
        Part::Action(tokens) => !is_word(tokens.first(), "else") && !is_word(tokens.first(), "end"),
    }) {
        let mut tokens = match part {
            Part::Text(text) => {
                nodes.push(Node::Text(text));
                continue;
            }
            Part::Action(tokens) => tokens,
        };
        if !is_word(tokens.first(), "if") {
            nodes.push(Node::Value(whole(tokens)?));
            continue;
        }
        tokens.remove(0);
        let mut branches = Vec::new();
        let otherwise = loop {
            let condition = whole(tokens)?;
            branches.push((condition, self::nodes(parts)?));
            let Some(Part::Action(mut next)) = parts.next() else {
                bail!("if without end");
            };
            if is_word(next.get(1), "if") && is_word(next.first(), "else") {
                tokens = next.split_off(2);
                continue;
            }
            ensure!(next.len() == 1, "unexpected {:?}", next[1]);
            if is_word(next.first(), "end") {
                break Vec::new();
            }
            let otherwise = self::nodes(parts)?;
            match parts.next() {
                Some(Part::Action(end)) if is_word(end.first(), "end") => break otherwise,
                _ => bail!("else without end"),
            }
        };
        nodes.push(Node::If(branches, otherwise));
    }
    Ok(nodes)
}

fn whole(tokens: Vec<Token>) -> anyhow::Result<Expression> {
    let mut tokens = tokens.into_iter().peekable();
    let expression = pipeline(&mut tokens)?;
    match tokens.next() {
        None => Ok(expression),
        Some(token) => bail!("unexpected {token:?}"),
    }
}

fn pipeline(tokens: &mut Peekable<IntoIter<Token>>) -> anyhow::Result<Expression> {
    let mut result = command(tokens, None)?;
    while tokens.next_if_eq(&Token::Pipe).is_some() {
        result = command(tokens, Some(result))?;
    }
    Ok(result)
}

/// A single value, or a function with its arguments. `piped` is the last one.
fn command(
    tokens: &mut Peekable<IntoIter<Token>>,
    piped: Option<Expression>,
) -> anyhow::Result<Expression> {
    let is_piped = piped.is_some();
    let function = match tokens.peek() {
        Some(Token::Word(name)) if !matches!(name.as_str(), "true" | "false") => {
            let name = name.clone();
            tokens.next();
            let function = Function::find(&name);
            let (function, count) =
                function.with_context(|| format!("unknown function {name:?}"))?;
            Some((name, function, count))
        }
        _ => None,
    };
    let mut arguments = Vec::new();
    while let Some(token) = tokens.next_if(|t| !matches!(t, Token::Close | Token::Pipe)) {
        arguments.push(match token {
            Token::Text(text) => Expression::Literal(Value::Text(text)),
            Token::Number(number) => Expression::Literal(Value::Number(number)),
            Token::Word(word) if word == "true" || word == "false" => {
                Expression::Literal(Value::Bool(word == "true"))
            }
            Token::Field(name) => Expression::Field(match name.as_str() {
                "ID" => Field::Id,
                "Question" => Field::Question,
                "QuestionClass" => Field::Class,
                "QuestionType" => Field::Type,
                "Blocklist" => Field::Blocklist,
                "BlocklistRule" => Field::Rule,
                _ => bail!("unknown field {name:?}"),
            }),
            Token::Open => {
                let inner = pipeline(tokens)?;
                ensure!(tokens.next() == Some(Token::Close), "( without )");
                inner
            }
            token => bail!("unexpected {token:?}"),
        });
    }
    arguments.extend(piped);
    match function {
        Some((name, function, count)) => {
            ensure!(
                count.contains(&arguments.len()),
                "wrong number of arguments for {name}"
            );
            Ok(Expression::Call(function, arguments))
        }
        None => {
            ensure!(!is_piped, "expected a function after |");
            ensure!(arguments.len() == 1, "expected one value");
            Ok(arguments.remove(0))
        }
    }
}

#[cfg(test)]
mod tests {
    use hickory_proto::rr::RecordType;

    use super::*;
    use crate::testing::query;

    #[test]
    fn renders() {
        let mut query = query("1-2-3-4.rebind.", RecordType::A);
        query.metadata.id = 7;
        let input = Input::new(&query, None);
        for (text, expected) in [
            ("plain", "plain"),
            (
                "{{ .Question }} IN {{.QuestionType}}",
                "1-2-3-4.rebind. IN A",
            ),
            ("{{ trimSuffix .Question \".rebind.\"}}!", "1-2-3-4!"),
            (
                "{{ replaceAll ( index ( split .Question \".\" ) 0 ) \"-\" \".\" }}",
                "1.2.3.4",
            ),
            (
                "{{ if (eq .QuestionType \"AAAA\") }}ns6{{ else }}ns4{{ end }}.example.com.",
                "ns4.example.com.",
            ),
            (
                "{{if eq .ID 1}}a{{else if eq .ID 6 7}}b{{else}}c{{end}}",
                "b",
            ),
            ("a {{- /* none */ -}} b {{ .ID }}", "ab 7"),
            ("{{ `}}` }}{{ \"a\\\"b\" }}", "}}a\"b"),
            ("{{ .Question | split \"a.b\" | len }}", "1"),
            ("{{ join (split \"a.b\" \".\") \"-\" }}", "a-b"),
            ("{{ if and .Blocklist (not .Blocklist) }}x{{ end }}", ""),
            ("{{ or .Blocklist \"none\" }}", "none"),
        ] {
            let template = Template::parse(text).unwrap_or_else(|e| panic!("{text}: {e}"));
            assert_eq!(template.render(&input).unwrap(), expected, "{text}");
        }
        let short = Template::parse("{{ index (split .Question \".\") 9 }}").unwrap();
        assert!(short.render(&input).is_err());
    }

    #[test]
    fn rejects_mistakes() {
        for text in [
            "{{ .Question",
            "{{ .Qestion }}",
            "{{ upper .Question }}",
            "{{ trimSuffix .Question }}",
            "{{ if .ID }}",
            "{{ end }}",
            "{{ if .ID }}{{ else }}{{ else }}{{ end }}",
            "{{ (.ID }}",
            "{{ .ID .ID }}",
            "{{ range .ID }}{{ end }}",
            "{{ \"a }}",
            "{{ .ID | }}",
        ] {
            assert!(Template::parse(text).is_err(), "{text}");
        }
    }
}
