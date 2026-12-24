//! DNS messages as objects of a script. A record or option that a script gets
//! from a message is the same one that is in the message, not a copy.

use std::cell::RefCell;
use std::net::IpAddr;
use std::rc::Rc;

use hickory_proto::op::{
    Edns, EdnsFlags, Message, MessageType, Metadata, OpCode, Query, ResponseCode,
};
use hickory_proto::rr::rdata::TSIG;
use hickory_proto::rr::rdata::opt::{EdnsCode, EdnsOption};
use hickory_proto::rr::{DNSClass, RData, Record, RecordType};
use hickory_proto::serialize::binary::{
    BinDecoder, BinEncodable, BinEncoder, NameEncoding, Restrict,
};
use mlua::{
    AnyUserData, Error, IntoLua, Lua, MetaMethod, Result, Table, UserData, UserDataMethods, Value,
};
use rdns_core::{ClientInfo, UpstreamAnswer};

use crate::fields::{self, Fields, Kind, LOCAL, OPTIONS, OptionType};

const OPT: u16 = 41;

fn error(message: impl std::fmt::Display) -> Error {
    Error::runtime(message)
}

fn no_field(object: &str, name: &str) -> Error {
    error(format!("{object} does not have field {name:?}"))
}

/// The integer part of a number.
fn integer(value: Value, max: u64) -> Result<u64> {
    let number = match value {
        Value::Integer(number) => number as f64,
        Value::Number(number) => number,
        Value::String(text) => text
            .to_str()
            .ok()
            .and_then(|text| text.trim().parse().ok())
            .ok_or_else(|| error("expected number, got string"))?,
        other => return Err(expected("number", &other)),
    };
    if !(0.0..=max as f64).contains(&number.trunc()) {
        return Err(error(format!("{number} is not between 0 and {max}")));
    }
    // Rounds down to the maximum if that isn't exact as a float.
    Ok((number as u64).min(max))
}

fn small(value: Value) -> Result<u16> {
    integer(value, u16::MAX.into()).map(|number| number as u16)
}

fn text(value: &Value) -> Result<Vec<u8>> {
    match value {
        Value::String(text) => Ok(text.as_bytes().to_vec()),
        Value::Number(_) | Value::Integer(_) => Ok(value.to_string()?.into_bytes()),
        other => Err(expected("string", other)),
    }
}

fn boolean(value: &Value) -> Result<bool> {
    value.as_boolean().ok_or_else(|| expected("boolean", value))
}

fn expected(what: &str, value: &Value) -> Error {
    error(format!("expected {what}, got {}", value.type_name()))
}

fn array(value: &Value) -> Result<Vec<Value>> {
    let table = value.as_table().ok_or_else(|| expected("array", value))?;
    table.sequence_values().collect()
}

/// The data of a record or option. It is only taken apart when needed, so what
/// a script doesn't touch stays exactly as it was.
#[derive(Clone)]
enum Data<T> {
    Original(T),
    Fields(Vec<fields::Value>),
}

fn field_to_lua(lua: &Lua, value: &fields::Value) -> Result<Value> {
    Ok(match value {
        fields::Value::Number(number) => Value::Number(*number as f64),
        fields::Value::Text(text) => Value::String(lua.create_string(text)?),
        fields::Value::Texts(texts) => {
            let texts: Result<Vec<_>> = texts.iter().map(|t| lua.create_string(t)).collect();
            texts?.into_lua(lua)?
        }
        fields::Value::Numbers(numbers) => numbers.clone().into_lua(lua)?,
        fields::Value::Address(None) => Value::Nil,
        fields::Value::Address(Some(ip)) => ip.to_string().into_lua(lua)?,
    })
}

fn field_from_lua(kind: Kind, value: Value) -> Result<fields::Value> {
    Ok(match kind.default() {
        fields::Value::Number(_) => fields::Value::Number(integer(value, kind.max())?),
        fields::Value::Text(_) => fields::Value::Text(text(&value)?),
        fields::Value::Texts(_) => {
            let texts = array(&value)?;
            fields::Value::Texts(texts.iter().map(text).collect::<Result<_>>()?)
        }
        fields::Value::Numbers(_) => {
            let numbers = array(&value)?.into_iter();
            let numbers = numbers.map(|n| integer(n, kind.max()).map(|n| n as u16));
            fields::Value::Numbers(numbers.collect::<Result<_>>()?)
        }
        fields::Value::Address(_) if value.is_nil() => fields::Value::Address(None),
        fields::Value::Address(_) => {
            let text = text(&value)?;
            let text = String::from_utf8_lossy(&text);
            let invalid = || error(format!("invalid IP address {text:?}"));
            let address: IpAddr = text.parse().map_err(|_| invalid())?;
            fields::Value::Address(Some(match (kind, address) {
                (Kind::V4, address) => match address.to_canonical() {
                    IpAddr::V4(ip) => ip.into(),
                    IpAddr::V6(_) => return Err(invalid()),
                },
                (Kind::V6, IpAddr::V4(ip)) => ip.to_ipv6_mapped().into(),
                (_, address) => address,
            }))
        }
    })
}

/// Any record except for EDNS.
pub struct Rr {
    name: String,
    rtype: u16,
    class: u16,
    ttl: u32,
    data: Data<RData>,
}

impl Rr {
    fn from_record(record: Record) -> Self {
        Self {
            name: fields::name_to_text(&record.name),
            rtype: record.record_type().into(),
            class: record.dns_class.into(),
            ttl: record.ttl,
            data: Data::Original(record.data),
        }
    }

    fn to_record(&self) -> std::result::Result<Record, String> {
        let name = fields::name_from_text(self.name.as_bytes())?;
        let data = match &self.data {
            Data::Original(data) => data.clone(),
            Data::Fields(values) => {
                let fields = fields::record_fields(self.rtype);
                let wire = fields::encode(fields, values)
                    .map_err(|error| format!("record {}: {error}", self.name))?;
                let len = u16::try_from(wire.len()).map_err(|_| "a record is too long")?;
                RData::read(
                    &mut BinDecoder::new(&wire),
                    self.rtype.into(),
                    Restrict::new(len),
                )
                .map_err(|error| format!("record {}: {error}", self.name))?
            }
        };
        let mut record = Record::from_rdata(name, self.ttl, data);
        record.dns_class = DNSClass::from(self.class);
        Ok(record)
    }

    /// The fields that depend on the type, and where one of them is.
    fn find(&self, name: &str) -> Result<(Fields, usize)> {
        let fields = fields::record_fields(self.rtype);
        let index = fields.iter().position(|(field, _)| *field == name);
        let index = index.ok_or_else(|| no_field("RR", name))?;
        Ok((fields, index))
    }

    fn values(&self, fields: Fields) -> Result<Vec<fields::Value>> {
        match &self.data {
            Data::Fields(values) => Ok(values.clone()),
            Data::Original(data) => {
                let wire = rdata_wire(data).map_err(error)?;
                fields::decode(fields, 0, &wire).map_err(error)
            }
        }
    }

    fn get(&self, lua: &Lua, name: &str) -> Result<Value> {
        Ok(match name {
            "name" => self.name.as_str().into_lua(lua)?,
            "rtype" => self.rtype.into_lua(lua)?,
            "class" => self.class.into_lua(lua)?,
            "ttl" => self.ttl.into_lua(lua)?,
            "rdlength" => match &self.data {
                Data::Original(data) => rdata_wire(data).map_err(error)?.len(),
                Data::Fields(_) => 0,
            }
            .into_lua(lua)?,
            _ => {
                let (fields, index) = self.find(name)?;
                field_to_lua(lua, &self.values(fields)?[index])?
            }
        })
    }

    fn set(&mut self, name: &str, value: Value) -> Result<()> {
        match name {
            "name" => self.name = String::from_utf8(text(&value)?).map_err(error)?,
            "class" => self.class = small(value)?,
            "ttl" => self.ttl = integer(value, u32::MAX.into())? as u32,
            "rtype" | "rdlength" => return Err(error(format!("cannot change {name}"))),
            _ => {
                let (fields, index) = self.find(name)?;
                let value = field_from_lua(fields[index].1, value)
                    .map_err(|e| error(format!("{name}: {e}")))?;
                let mut values = self.values(fields)?;
                values[index] = value;
                self.data = Data::Fields(values);
            }
        }
        Ok(())
    }
}

/// Without compressed names.
fn rdata_wire(data: &RData) -> std::result::Result<Vec<u8>, String> {
    let mut wire = Vec::new();
    let mut encoder = BinEncoder::new(&mut wire);
    encoder.set_name_encoding(NameEncoding::Uncompressed);
    data.emit(&mut encoder).map_err(|error| error.to_string())?;
    Ok(wire)
}

pub struct LuaRr(Rc<RefCell<Rr>>);

impl UserData for LuaRr {
    fn add_methods<M: UserDataMethods<Self>>(methods: &mut M) {
        methods.add_meta_method(MetaMethod::Index, |lua, this, name: String| {
            this.0.borrow().get(lua, &name)
        });
        methods.add_meta_method(
            MetaMethod::NewIndex,
            |_, this, (name, value): (String, Value)| this.0.borrow_mut().set(&name, value),
        );
    }
}

fn new_rr(_: &Lua, table: Table) -> Result<LuaRr> {
    let rtype = small(table.get("rtype")?).map_err(|e| error(format!("rtype: {e}")))?;
    if rtype == OPT {
        return Err(error("use OPT.new for EDNS"));
    }
    let fields = fields::record_fields(rtype);
    let mut rr = Rr {
        name: String::new(),
        rtype,
        class: 0,
        ttl: 0,
        data: Data::Fields(fields.iter().map(|(_, kind)| kind.default()).collect()),
    };
    for pair in table.pairs::<String, Value>() {
        let (name, value) = pair?;
        if name != "rtype" {
            rr.set(&name, value)?;
        }
    }
    Ok(LuaRr(Rc::new(RefCell::new(rr))))
}

pub struct Ext {
    code: u16,
    kind: &'static OptionType,
    data: Data<Vec<u8>>,
}

impl Ext {
    fn from_wire(code: u16, wire: Vec<u8>) -> Self {
        let kind = OPTIONS.iter().find(|kind| kind.code == code);
        Self {
            code,
            kind: kind.unwrap_or(&LOCAL),
            data: Data::Original(wire),
        }
    }

    fn to_option(&self) -> std::result::Result<(EdnsCode, EdnsOption), String> {
        let wire = match &self.data {
            Data::Original(wire) => wire.clone(),
            Data::Fields(values) => fields::encode(self.kind.fields, values)
                .map_err(|error| format!("{}: {error}", self.kind.name))?,
        };
        let code = EdnsCode::from(self.code);
        let option = EdnsOption::try_from((code, &wire[..]));
        Ok((code, option.unwrap_or(EdnsOption::Unknown(self.code, wire))))
    }

    fn values(&self) -> Result<Vec<fields::Value>> {
        match &self.data {
            Data::Fields(values) => Ok(values.clone()),
            Data::Original(wire) => fields::decode(self.kind.fields, self.code, wire)
                .map_err(|e| error(format!("{}: {e}", self.kind.name))),
        }
    }

    fn find(&self, name: &str) -> Result<usize> {
        let mut names = self.kind.fields.iter();
        let index = names.position(|(field, _)| *field == name);
        index.ok_or_else(|| no_field(self.kind.name, name))
    }

    fn set(&mut self, index: usize, value: Value) -> Result<()> {
        let kind = self.kind.fields[index].1;
        let value = field_from_lua(kind, value)?;
        if let (Kind::Code, fields::Value::Number(code)) = (kind, &value) {
            self.code = *code as u16;
        }
        let mut values = self.values()?;
        values[index] = value;
        self.data = Data::Fields(values);
        Ok(())
    }
}

pub struct LuaExt(Rc<RefCell<Ext>>);

impl UserData for LuaExt {
    fn add_methods<M: UserDataMethods<Self>>(methods: &mut M) {
        methods.add_meta_method(MetaMethod::Index, |lua, this, name: String| {
            let ext = this.0.borrow();
            if name == "option" {
                return ext.code.into_lua(lua);
            }
            field_to_lua(lua, &ext.values()?[ext.find(&name)?])
        });
        methods.add_meta_method(
            MetaMethod::NewIndex,
            |_, this, (name, value): (String, Value)| {
                let mut ext = this.0.borrow_mut();
                let index = ext.find(&name)?;
                ext.set(index, value)
                    .map_err(|e| error(format!("{name}: {e}")))
            },
        );
    }
}

fn new_ext(kind: &'static OptionType, arguments: mlua::Variadic<Value>) -> Result<LuaExt> {
    let defaults = kind.fields.iter().map(|(_, kind)| kind.default());
    let mut ext = Ext {
        code: kind.code,
        kind,
        data: Data::Fields(defaults.collect()),
    };
    for (index, value) in arguments.into_iter().enumerate().take(kind.fields.len()) {
        ext.set(index, value)
            .map_err(|e| error(format!("{}: {e}", kind.fields[index].0)))?;
    }
    Ok(LuaExt(Rc::new(RefCell::new(ext))))
}

/// The record with the options of EDNS.
pub struct Opt {
    size: u16,
    /// The upper bits of the response code.
    rcode: u8,
    version: u8,
    flags: EdnsFlags,
    options: Vec<Rc<RefCell<Ext>>>,
}

impl Opt {
    fn from_edns(edns: &Edns) -> std::result::Result<Self, String> {
        let mut options = Vec::new();
        for (code, option) in edns.options().as_ref() {
            let wire = option.to_bytes().map_err(|error| error.to_string())?;
            options.push(Rc::new(RefCell::new(Ext::from_wire((*code).into(), wire))));
        }
        Ok(Self {
            size: edns.max_payload(),
            rcode: edns.rcode_high(),
            version: edns.version(),
            flags: *edns.flags(),
            options,
        })
    }

    fn to_edns(&self) -> std::result::Result<Edns, String> {
        let mut edns = Edns::new();
        edns.set_max_payload(self.size)
            .set_version(self.version)
            .set_rcode_high(self.rcode);
        *edns.flags_mut() = self.flags;
        for option in &self.options {
            let option = option.borrow().to_option()?;
            edns.options_mut().options.push(option);
        }
        Ok(edns)
    }

    fn get(&self, lua: &Lua, name: &str) -> Result<Value> {
        match name {
            "udp_size" | "class" => self.size.into_lua(lua),
            "do_bit" => self.flags.dnssec_ok.into_lua(lua),
            "version" => self.version.into_lua(lua),
            // As if it were the whole response code, but only 8 bits of it.
            "extended_rcode" => (self.rcode << 4).into_lua(lua),
            "option" => {
                let options = self.options.iter().map(|o| LuaExt(o.clone()));
                lua.create_sequence_from(options)?.into_lua(lua)
            }
            "name" => ".".into_lua(lua),
            "rtype" => OPT.into_lua(lua),
            _ => Err(no_field("OPT", name)),
        }
    }

    fn set(&mut self, name: &str, value: Value) -> Result<()> {
        match name {
            "udp_size" => self.size = small(value)?,
            "do_bit" => self.flags.dnssec_ok = boolean(&value)?,
            "version" => self.version = integer(value, 255)? as u8,
            "extended_rcode" => self.rcode = (integer(value, 0xfff)? >> 4) as u8,
            "option" => {
                let options = array(&value)?.into_iter().map(|option| {
                    let option = option.as_userdata().map(AnyUserData::borrow::<LuaExt>);
                    let option = option.and_then(Result::ok);
                    let option = option.ok_or_else(|| error("expected EDNS0 options"))?;
                    Ok(option.0.clone())
                });
                self.options = options.collect::<Result<_>>()?;
            }
            _ => return Err(no_field("OPT", name)),
        }
        Ok(())
    }
}

pub struct LuaOpt(Rc<RefCell<Opt>>);

impl UserData for LuaOpt {
    fn add_methods<M: UserDataMethods<Self>>(methods: &mut M) {
        methods.add_meta_method(MetaMethod::Index, |lua, this, name: String| {
            this.0.borrow().get(lua, &name)
        });
        methods.add_meta_method(
            MetaMethod::NewIndex,
            |_, this, (name, value): (String, Value)| this.0.borrow_mut().set(&name, value),
        );
    }
}

fn new_opt(size: u16, dnssec_ok: bool) -> LuaOpt {
    LuaOpt(Rc::new(RefCell::new(Opt {
        size,
        rcode: 0,
        version: 0,
        flags: EdnsFlags { dnssec_ok, z: 0 },
        options: Vec::new(),
    })))
}

#[derive(Clone)]
struct Question {
    name: String,
    qtype: u16,
    qclass: u16,
}

pub struct LuaQuestion(RefCell<Question>);

impl UserData for LuaQuestion {
    fn add_methods<M: UserDataMethods<Self>>(methods: &mut M) {
        methods.add_meta_method(MetaMethod::Index, |lua, this, name: String| {
            let question = this.0.borrow();
            match name.as_str() {
                "name" => question.name.as_str().into_lua(lua),
                "qtype" => question.qtype.into_lua(lua),
                "qclass" => question.qclass.into_lua(lua),
                _ => Err(no_field("question", &name)),
            }
        });
        methods.add_meta_method(
            MetaMethod::NewIndex,
            |_, this, (name, value): (String, Value)| {
                let mut question = this.0.borrow_mut();
                match name.as_str() {
                    "name" => question.name = String::from_utf8(text(&value)?).map_err(error)?,
                    "qtype" => question.qtype = small(value)?,
                    "qclass" => question.qclass = small(value)?,
                    _ => return Err(no_field("question", &name)),
                }
                Ok(())
            },
        );
    }
}

/// A message. EDNS isn't part of `extra` here, but scripts see it there.
pub struct Msg {
    metadata: Metadata,
    /// All 12 bits.
    rcode: u16,
    questions: Vec<Question>,
    answer: Vec<Rc<RefCell<Rr>>>,
    ns: Vec<Rc<RefCell<Rr>>>,
    extra: Vec<Rc<RefCell<Rr>>>,
    opt: Option<Rc<RefCell<Opt>>>,
    signature: Option<Box<Record<TSIG>>>,
    /// The answer of an upstream server that this was made from.
    pub origin: Option<UpstreamAnswer>,
}

impl Msg {
    fn new() -> Self {
        let message = Message::new(0, MessageType::Query, OpCode::Query);
        Self::from_message(message).expect("is empty")
    }

    pub fn from_message(message: Message) -> std::result::Result<Self, String> {
        let records = |records: Vec<Record>| {
            let records = records.into_iter().map(Rr::from_record);
            records.map(|rr| Rc::new(RefCell::new(rr))).collect()
        };
        let questions = message.queries.iter().map(|query| Question {
            name: fields::name_to_text(&query.name),
            qtype: query.query_type.into(),
            qclass: query.query_class.into(),
        });
        let opt = message.edns.as_ref().map(Opt::from_edns).transpose()?;
        Ok(Self {
            rcode: message.metadata.response_code.into(),
            metadata: message.metadata,
            questions: questions.collect(),
            answer: records(message.answers),
            ns: records(message.authorities),
            extra: records(message.additionals),
            opt: opt.map(|opt| Rc::new(RefCell::new(opt))),
            signature: message.signature,
            origin: None,
        })
    }

    pub fn to_message(&self) -> std::result::Result<Message, String> {
        let records = |records: &[Rc<RefCell<Rr>>]| {
            let records = records.iter().map(|rr| rr.borrow().to_record());
            records.collect::<std::result::Result<Vec<_>, _>>()
        };
        let mut message = Message::new(0, MessageType::Query, OpCode::Query);
        message.metadata = self.metadata;
        for question in &self.questions {
            let mut query = Query::new();
            query.name = fields::name_from_text(question.name.as_bytes())?;
            query.query_type = RecordType::from(question.qtype);
            query.query_class = DNSClass::from(question.qclass);
            message.queries.push(query);
        }
        message.answers = records(&self.answer)?;
        message.authorities = records(&self.ns)?;
        message.additionals = records(&self.extra)?;
        message.signature = self.signature.clone();
        message.edns = match &self.opt {
            Some(opt) => Some(opt.borrow().to_edns()?),
            None => None,
        };
        let high = (self.rcode >> 4) as u8;
        if high != 0 && message.edns.is_none() {
            return Err(format!("rcode {} needs EDNS", self.rcode));
        }
        // One that is only set in the EDNS record counts as well.
        let high = match &message.edns {
            Some(edns) if high == 0 => edns.rcode_high(),
            _ => high,
        };
        if let Some(edns) = &mut message.edns {
            edns.set_rcode_high(high);
        }
        message.metadata.response_code = ResponseCode::from(high, self.rcode as u8 & 0x0f);
        Ok(message)
    }

    fn get(&self, lua: &Lua, name: &str) -> Result<Value> {
        let records = |records: &[Rc<RefCell<Rr>>], opt: Option<&Rc<RefCell<Opt>>>| {
            let table = lua.create_table()?;
            for rr in records {
                table.raw_push(LuaRr(rr.clone()))?;
            }
            if let Some(opt) = opt {
                table.raw_push(LuaOpt(opt.clone()))?;
            }
            table.into_lua(lua)
        };
        let metadata = &self.metadata;
        match name {
            "questions" => {
                let questions = self.questions.iter().cloned();
                let questions = questions.map(|question| LuaQuestion(RefCell::new(question)));
                lua.create_sequence_from(questions)?.into_lua(lua)
            }
            "id" => metadata.id.into_lua(lua),
            "response" => (metadata.message_type == MessageType::Response).into_lua(lua),
            "rcode" => self.rcode.into_lua(lua),
            "recursion_desired" => metadata.recursion_desired.into_lua(lua),
            "recursion_available" => metadata.recursion_available.into_lua(lua),
            "authenticated_data" => metadata.authentic_data.into_lua(lua),
            "answer" => records(&self.answer, None),
            "ns" => records(&self.ns, None),
            "extra" => records(&self.extra, self.opt.as_ref()),
            _ => Err(no_field("message", name)),
        }
    }

    fn set(&mut self, name: &str, value: Value) -> Result<()> {
        let metadata = &mut self.metadata;
        match name {
            "questions" => {
                let questions = array(&value)?.into_iter().map(|question| {
                    let question = question
                        .as_userdata()
                        .map(AnyUserData::borrow::<LuaQuestion>);
                    let question = question.and_then(Result::ok);
                    let question = question.ok_or_else(|| error("expected questions"))?;
                    Ok(question.0.borrow().clone())
                });
                self.questions = questions.collect::<Result<_>>()?;
            }
            "id" => metadata.id = small(value)?,
            "response" => {
                metadata.message_type = if boolean(&value)? {
                    MessageType::Response
                } else {
                    MessageType::Query
                };
            }
            "rcode" => self.rcode = integer(value, 0xfff)? as u16,
            "recursion_desired" => metadata.recursion_desired = boolean(&value)?,
            "recursion_available" => metadata.recursion_available = boolean(&value)?,
            "authenticated_data" => metadata.authentic_data = boolean(&value)?,
            "answer" => self.answer = no_edns(&value)?,
            "ns" => self.ns = no_edns(&value)?,
            "extra" => (self.extra, self.opt) = records(&value)?,
            _ => return Err(no_field("message", name)),
        }
        Ok(())
    }

    fn set_reply(&mut self, query: &Self) {
        let (from, metadata) = (&query.metadata, &mut self.metadata);
        metadata.id = from.id;
        metadata.message_type = MessageType::Response;
        metadata.op_code = from.op_code;
        if from.op_code == OpCode::Query {
            metadata.recursion_desired = from.recursion_desired;
            metadata.checking_disabled = from.checking_disabled;
        }
        self.rcode = 0;
        if let Some(question) = query.questions.first() {
            self.questions = vec![question.clone()];
        }
    }
}

type Records = (Vec<Rc<RefCell<Rr>>>, Option<Rc<RefCell<Opt>>>);

fn records(value: &Value) -> Result<Records> {
    let (mut records, mut opt) = (Vec::new(), None);
    for value in array(value)? {
        let object = value.as_userdata().ok_or_else(|| expected("RR", &value))?;
        if let Ok(rr) = object.borrow::<LuaRr>() {
            records.push(rr.0.clone());
        } else if let Ok(found) = object.borrow::<LuaOpt>() {
            opt = Some(found.0.clone());
        } else {
            return Err(error("expected records"));
        }
    }
    Ok((records, opt))
}

fn no_edns(value: &Value) -> Result<Vec<Rc<RefCell<Rr>>>> {
    match records(value)? {
        (records, None) => Ok(records),
        _ => Err(error("OPT records only belong into extra")),
    }
}

pub struct LuaMsg(pub RefCell<Msg>);

impl UserData for LuaMsg {
    fn add_methods<M: UserDataMethods<Self>>(methods: &mut M) {
        methods.add_function(
            "set_reply",
            |_, (this, query): (AnyUserData, AnyUserData)| {
                if this != query {
                    let query = query.borrow::<Self>()?;
                    this.borrow::<Self>()?
                        .0
                        .borrow_mut()
                        .set_reply(&query.0.borrow());
                } else {
                    this.borrow::<Self>()?.0.borrow_mut().metadata.message_type =
                        MessageType::Response;
                }
                Ok(this)
            },
        );
        methods.add_function(
            "set_question",
            |_, (this, name, qtype): (AnyUserData, Value, Value)| {
                {
                    let object = this.borrow::<Self>()?;
                    let mut msg = object.0.borrow_mut();
                    msg.questions = vec![Question {
                        name: String::from_utf8(text(&name)?).map_err(error)?,
                        qtype: small(qtype)?,
                        qclass: 1,
                    }];
                    msg.metadata.id = rand::random();
                    msg.metadata.recursion_desired = true;
                }
                Ok(this)
            },
        );
        methods.add_method("is_edns0", |_, this, ()| {
            Ok(this.0.borrow().opt.clone().map(LuaOpt))
        });
        methods.add_function(
            "set_edns0",
            |_, (this, size, dnssec_ok): (AnyUserData, Value, Value)| {
                let opt = new_opt(small(size)?, boolean(&dnssec_ok)?);
                this.borrow::<Self>()?.0.borrow_mut().opt = Some(opt.0);
                Ok(this)
            },
        );
        methods.add_meta_method(MetaMethod::Index, |lua, this, name: String| {
            this.0.borrow().get(lua, &name)
        });
        methods.add_meta_method(
            MetaMethod::NewIndex,
            |_, this, (name, value): (String, Value)| this.0.borrow_mut().set(&name, value),
        );
    }
}

/// The error of a resolver, or one that a script makes.
pub struct LuaError(pub String);

impl UserData for LuaError {
    fn add_methods<M: UserDataMethods<Self>>(methods: &mut M) {
        methods.add_method("error", |_, this, ()| Ok(this.0.clone()));
        methods.add_meta_method(MetaMethod::ToString, |_, this, ()| Ok(this.0.clone()));
    }
}

pub struct LuaClient(pub ClientInfo);

impl UserData for LuaClient {
    fn add_methods<M: UserDataMethods<Self>>(methods: &mut M) {
        methods.add_meta_method(MetaMethod::Index, |lua, this, name: String| {
            let client = &this.0;
            match name.as_str() {
                "source_ip" => client.source_ip.to_string().into_lua(lua),
                "doh_path" => client
                    .http_path
                    .as_deref()
                    .unwrap_or_default()
                    .into_lua(lua),
                "tls_server_name" => {
                    let name = client.server_name.as_deref();
                    name.unwrap_or_default().into_lua(lua)
                }
                "listener" => (&*client.listener).into_lua(lua),
                "tenant" => client.tenant.as_ref().map(|t| t.as_str()).into_lua(lua),
                _ => Err(no_field("clientinfo", &name)),
            }
        });
    }
}

/// Defines the types and constants.
pub fn register(lua: &Lua) -> Result<()> {
    let globals = lua.globals();
    let constants = [
        ("Type", fields::TYPES),
        ("Class", fields::CLASSES),
        ("Rcode", fields::RCODES),
    ];
    for (prefix, names) in constants {
        for (name, number) in names {
            globals.set(format!("{prefix}{name}"), *number)?;
        }
    }
    let class = |name: &str, new: mlua::Function| {
        let table = lua.create_table()?;
        table.set("new", new)?;
        globals.set(name, table)
    };
    let message = |_: &Lua, ()| Ok(LuaMsg(RefCell::new(Msg::new())));
    class("Message", lua.create_function(message)?)?;
    let question = |_: &Lua, (name, qtype, qclass): (Value, Value, Value)| {
        let number = |value: Value, default| match value {
            Value::Nil => Ok(default),
            value => small(value),
        };
        let name = match name {
            Value::Nil => Vec::new(),
            name => text(&name)?,
        };
        Ok(LuaQuestion(RefCell::new(Question {
            name: String::from_utf8(name).map_err(error)?,
            qtype: number(qtype, 0)?,
            qclass: number(qclass, 1)?,
        })))
    };
    class("Question", lua.create_function(question)?)?;
    class("RR", lua.create_function(new_rr)?)?;
    let opt = |_: &Lua, (size, dnssec_ok): (Value, Option<bool>)| {
        let size = if size.is_nil() { 0 } else { small(size)? };
        Ok(new_opt(size, dnssec_ok.unwrap_or_default()))
    };
    class("OPT", lua.create_function(opt)?)?;
    for kind in OPTIONS.iter().chain([&LOCAL]) {
        let new = lua.create_function(move |_, arguments| new_ext(kind, arguments))?;
        class(kind.name, new)?;
        if kind.code != 0 {
            // Without the underscores, like EDNS0TCPKEEPALIVE.
            globals.set(kind.name.replace('_', ""), kind.code)?;
        }
    }
    let new_error = |_: &Lua, message: String| Ok(LuaError(message));
    class("Error", lua.create_function(new_error)?)
}
