use std::sync::atomic::{AtomicUsize, Ordering};

use hickory_proto::op::{MessageType, OpCode, Query, ResponseCode};
use hickory_proto::rr::rdata::opt::{EdnsCode, EdnsOption};
use hickory_proto::rr::{Name, RData, Record, RecordType};
use rdns_core::TenantId;

use super::*;

/// Answers with an address, or not at all for `fail.test`.
#[derive(Default)]
struct Upstream {
    hits: AtomicUsize,
    delay: Duration,
}

#[async_trait]
impl Resolver for Upstream {
    fn id(&self) -> &str {
        "upstream"
    }

    async fn resolve(&self, query: &Message, _: &ClientInfo) -> Result<Answer, ResolveError> {
        self.hits.fetch_add(1, Ordering::Relaxed);
        tokio::time::sleep(self.delay).await;
        let name = &query.queries[0].name;
        match name.to_ascii().as_str() {
            "fail.test." => return Err(ResolveError("no answer".into())),
            "drop.test." => return Ok(Answer::Drop),
            "panic.test." => panic!("as the test wants"),
            _ => {}
        }
        let mut message = rdns_core::reply(query, ResponseCode::NoError);
        let address = RData::A("10.0.0.1".parse().unwrap());
        message.answers = vec![Record::from_rdata(name.clone(), 60, address)];
        Ok(Answer::Upstream(UpstreamAnswer::new(message)))
    }
}

fn load(script: &str, sandbox: bool, upstream: Arc<dyn Resolver>) -> anyhow::Result<Script> {
    let options = ScriptOptions {
        script: script.into(),
        concurrency: 2,
        sandbox,
    };
    Script::new("lua", options, vec![upstream])
}

fn query(name: &str) -> Message {
    let mut message = Message::new(1234, MessageType::Query, OpCode::Query);
    message.metadata.recursion_desired = true;
    let name = Name::from_ascii(name).unwrap();
    message.queries.push(Query::query(name, RecordType::A));
    message
}

fn client() -> ClientInfo {
    ClientInfo {
        source_ip: "192.168.1.100".parse().unwrap(),
        tenant: TenantId::new("acme"),
        listener: "my-listener".into(),
        server_name: Some("dns.example.com".into()),
        http_path: None,
        trace: Default::default(),
    }
}

async fn run(script: &str, query: &Message) -> Result<Answer, String> {
    let script = load(script, true, Arc::new(Upstream::default())).unwrap();
    let answer = script.resolve(query, &client()).await;
    answer.map_err(|error| error.0)
}

/// Runs the inside of `Resolve`, which uses `assert`.
async fn check(body: &str) {
    let script = format!("function Resolve(msg, ci)\n{body}\nreturn nil, nil\nend");
    let result = run(&script, &query("example.com.")).await;
    assert!(matches!(result, Ok(Answer::Drop)), "{result:?}");
}

async fn answer(body: &str, query: &Message) -> Message {
    let script = format!("function Resolve(msg, ci)\n{body}\nend");
    match run(&script, query).await {
        Ok(Answer::Policy(message)) => message,
        other => panic!("{other:?}"),
    }
}

const PASS: &str = "function Resolve(msg, ci) return Resolvers[1]:resolve(msg, ci) end";

#[tokio::test]
async fn passes_queries_on() {
    // Can be cached, since it is what the server sent.
    let result = run(PASS, &query("example.com.")).await;
    assert!(matches!(result, Ok(Answer::Upstream(_))), "{result:?}");
    let result = run(PASS, &query("drop.test.")).await;
    assert!(matches!(result, Ok(Answer::Drop)));
    let result = run(PASS, &query("fail.test.")).await;
    assert_eq!(result.unwrap_err(), "lua: no answer");
}

#[tokio::test]
async fn changed_answers_are_not_from_upstream() {
    let body = "
        local answer = Resolvers[1]:resolve(msg, ci)
        assert(#answer.answer == 1 and answer.answer[1].a == '10.0.0.1')
        answer.answer[1].ttl = 5
        return answer";
    let answer = answer(body, &query("example.com.")).await;
    assert_eq!(answer.answers[0].ttl, 5);
}

#[tokio::test]
async fn needs_the_function() {
    let load = |script| load(script, true, Arc::new(Upstream::default()));
    let error = |script| format!("{:#}", load(script).err().unwrap());
    assert!(error("function test() end").contains("no function Resolve"));
    assert!(error("Resolve = 1").contains("no function Resolve"));
    assert!(error("function Resolve(").contains("lua:1:"));
    assert!(error("while true do end").contains("took too long"));
    let script = "function Resolve() end Resolvers[1]:resolve(Message.new(), nil)";
    assert!(load(script).is_err());
}

#[tokio::test]
async fn returns_errors() {
    for (value, expected) in [
        ("nil, Error.new('no bueno')", "lua: no bueno"),
        ("nil, 'text'", "lua: text"),
        ("1", "lua: Resolve returned integer"),
        ("nil, {}", "lua: Resolve returned table as error"),
    ] {
        let script = format!("function Resolve() return {value} end");
        let error = run(&script, &query("example.com.")).await.unwrap_err();
        assert_eq!(error, expected);
    }
    check("assert(Error.new('text'):error() == 'text')").await;
}

#[tokio::test]
async fn answers_itself() {
    for body in [
        "local answer = Message.new()
         answer.id = msg.id
         answer.questions = { Question.new('example.com.', TypeA) }
         answer.response = true",
        "local answer = Message.new():set_question('example.com', TypeA)
         answer.id = msg.id
         answer.response = true",
        "local answer = Message.new():set_reply(msg)
         assert(answer.recursion_desired)",
    ] {
        let body = format!("{body} answer.rcode = RcodeNXDOMAIN return answer, nil");
        let query = query("example.com.");
        let answer = answer(&body, &query).await;
        assert_eq!(answer.metadata.id, 1234);
        assert_eq!(answer.metadata.message_type, MessageType::Response);
        assert_eq!(answer.metadata.response_code, ResponseCode::NXDomain);
        assert_eq!(answer.queries, query.queries);
    }
}

#[tokio::test]
async fn questions_and_messages() {
    check(
        "local q = Question.new('example.com.', TypeMX)
        assert(q.name == 'example.com.' and q.qtype == 15 and q.qclass == ClassIN)
        q.name = 'testing.'
        assert(q.name == 'testing.')
        assert(not pcall(function() return q.other end))
        assert(msg.questions[1].name == 'example.com.' and msg.id == 1234)
        assert(not msg.response and msg.rcode == RcodeNOERROR and not msg:is_edns0())
        assert(not pcall(function() return msg.other end))
        assert(not pcall(function() msg.id = 70000 end))
        assert(not pcall(function() msg.answer = { 1 } end))
        assert(not pcall(function() msg.answer = { OPT.new() } end))",
    )
    .await;
}

#[tokio::test]
async fn sections() {
    let body = "
        local answer = Message.new():set_reply(msg)
        local function new(rtype, key, value)
            return RR.new({ rtype = rtype, name = 'a.test', class = ClassIN, ttl = 300, [key] = value })
        end
        answer.answer = { new(TypeA, 'a', '1.2.3.4'), new(TypeAAAA, 'aaaa', '::1') }
        answer.ns = { new(TypeNS, 'ns', 'ns1.example.com.') }
        answer.extra = { new(TypeTXT, 'txt', { 'hello', 'w\\\\\"\\\\001' }) }
        return answer";
    let answer = answer(body, &query("example.com.")).await;
    let text = |records: &[Record]| {
        let records = records.iter().map(|record| record.to_string());
        records.collect::<Vec<_>>()
    };
    assert_eq!(
        text(&answer.answers),
        ["a.test. 300 IN A 1.2.3.4", "a.test. 300 IN AAAA ::1"]
    );
    assert_eq!(
        text(&answer.authorities),
        ["a.test. 300 IN NS ns1.example.com."]
    );
    let RData::TXT(txt) = &answer.additionals[0].data else {
        panic!()
    };
    assert_eq!(&*txt.txt_data[1], b"w\"\x01");
}

#[tokio::test]
async fn records_are_checked() {
    check(
        "local rr = RR.new({ rtype = TypeTXT, name = 'example.com.', txt = { 'hello' } })
        assert(rr.txt[1] == 'hello' and rr.ttl == 0)
        rr.txt = { 'bla' }
        assert(rr.txt[1] == 'bla')
        for _, change in ipairs({
            function() rr.rtype = 1 end,
            function() rr.a = '1.2.3.4' end,
            function() rr.txt = 'text' end,
            function() rr.ttl = 'text' end,
            function() RR.new({ name = 'a.' }) end,
            function() RR.new({ rtype = TypeOPT }) end,
            function() RR.new({ rtype = TypeA, a = '1.2.3' }) end,
            function() RR.new({ rtype = TypeA, a = '::1' }) end,
        }) do
            assert(not pcall(change))
        end",
    )
    .await;
    // These are only found once the message is needed.
    for record in [
        "{ rtype = TypeA, name = 'example.com.' }",
        "{ rtype = TypeA, name = 'a..b', a = '1.2.3.4' }",
        "{ rtype = TypeDS, name = 'a.', digest = 'xyz' }",
    ] {
        let script = format!(
            "function Resolve(msg)
                msg.answer = {{ RR.new({record}) }}
                return msg
            end"
        );
        assert!(
            run(&script, &query("example.com.")).await.is_err(),
            "{record}"
        );
    }
}

/// What a script sets is what it reads after the way through a message.
#[tokio::test]
async fn every_type_survives() {
    let mut message = query("example.com.");
    message.metadata.message_type = MessageType::Response;
    let mut body = String::from("local rrs = {}\n");
    let mut checks = String::new();
    let types = fields::TYPES.iter().map(|(_, rtype)| *rtype);
    // The others only exist in questions, and SIG not in answers.
    let types = types.filter(|rtype| !matches!(rtype, 0 | 24 | 41 | 128 | 250..=255));
    let mut count = 0;
    for rtype in types {
        count += 1;
        let mut set = String::new();
        for (name, kind) in fields::record_fields(rtype) {
            use fields::Kind::*;
            let value = match kind {
                U8 | U16 | U32 | U48 | U64 | OptionalU16 | OptionalU32 | Code => match *name {
                    "saltlength" => "2",
                    "hashlength" => "3",
                    // Only 3 is valid.
                    "protocol" => "3",
                    // These have a range.
                    "flags" | "version" | "flag" | "typecovered" => "1",
                    _ => "7",
                },
                Domain => "'a\\\\.b.test.'",
                Text => "'text'",
                Texts => "{ 'one', 'two \\\\\"' }",
                Hex | SizedHex => "'0aff'",
                Base64 => "'AQID'",
                SizedBase32 => "'04HGO'",
                Octets | Bytes => "'data'",
                Raw if matches!(rtype, 64 | 65) => "''",
                Raw => "'data'",
                Types => "{ 1, 46, 257 }",
                V4 | Subnet => "'192.0.2.1'",
                V6 => "'2001:db8::1'",
            };
            set += &format!("{name} = {value}, ");
        }
        body += &format!(
            "rrs[{count}] = RR.new({{ rtype = {rtype}, name = 'x.test.', class = 1, {set} }})\n"
        );
        checks += &format!("check({count}, {rtype}, {{ {set} }})\n");
    }
    body += "msg.answer = rrs return msg";
    let answer = answer(&body, &message).await;
    assert_eq!(answer.answers.len(), count);
    // As it comes from the network.
    let answer = Message::from_vec(&answer.to_vec().unwrap()).unwrap();
    let script = format!(
        "local function same(a, b)
            if type(a) ~= 'table' then return a == b end
            for i = 1, math.max(#a, #b) do if a[i] ~= b[i] then return false end end
            return true
        end
        function Resolve(msg)
            local function check(i, rtype, fields)
                local rr = msg.answer[i]
                assert(rr.rtype == rtype and rr.name == 'x.test.', rtype)
                for name, value in pairs(fields) do
                    assert(same(rr[name], value), rtype .. ' ' .. name .. ' ' .. tostring(rr[name]))
                end
            end
            {checks}
        end"
    );
    let result = run(&script, &answer).await;
    assert!(matches!(result, Ok(Answer::Drop)), "{result:?}");
}

#[tokio::test]
async fn options() {
    check(
        "local function test(option, code, values, name, value)
            assert(option.option == code, code)
            for key, value in pairs(values) do assert(option[key] == value, key) end
            option[name] = value
            assert(option[name] == value)
            assert(not pcall(function() return option.other end))
            assert(not pcall(function() option.option = 1 end))
        end
        test(EDNS0_COOKIE.new('24a5'), EDNS0COOKIE, { cookie = '24a5' }, 'cookie', 'bla')
        test(EDNS0_EDE.new(15, 'domain blocked'), EDNS0EDE,
            { infocode = 15, extratext = 'domain blocked' }, 'extratext', 'testing')
        test(EDNS0_ESU.new('http://example.com'), EDNS0ESU, { uri = 'http://example.com' }, 'uri', 'x')
        test(EDNS0_EXPIRE.new(123), EDNS0EXPIRE, { expire = 123 }, 'expire', 124)
        test(EDNS0_LLQ.new(1, 16, 0, 1234, 4321), EDNS0LLQ,
            { version = 1, opcode = 16, error = 0, id = 1234, leaselife = 4321 }, 'error', 1)
        test(EDNS0_LOCAL.new(65001, 'some'), 65001, { code = 65001, data = 'some' }, 'data', 'other')
        test(EDNS0_NSID.new('someid'), EDNS0NSID, { nsid = 'someid' }, 'nsid', 'other')
        test(EDNS0_PADDING.new('some'), EDNS0PADDING, { padding = 'some' }, 'padding', 'other')
        test(EDNS0_SUBNET.new(1, 32, 0, '192.168.0.0'), EDNS0SUBNET,
            { family = 1, sourcenetmask = 32, sourcescope = 0, address = '192.168.0.0' },
            'address', '172.16.0.0')
        test(EDNS0_TCP_KEEPALIVE.new(1), EDNS0TCPKEEPALIVE, { timeout = 1 }, 'timeout', 2)
        test(EDNS0_UL.new(1, 2), EDNS0UL, { lease = 1, keylease = 2 }, 'keylease', 3)
        for _, new in ipairs({ EDNS0_DAU, EDNS0_DHU, EDNS0_N3U }) do
            local option = new.new({ 1, 2, 3 })
            assert(option.algcode[3] == 3)
            option.algcode = { 0 }
            assert(#option.algcode == 1 and option.algcode[1] == 0)
        end",
    )
    .await;
}

#[tokio::test]
async fn options_survive() {
    let body = "
        msg:set_edns0(1232, true)
        msg:is_edns0().option = {
            EDNS0_COOKIE.new('24a5ac1a012345ff'), EDNS0_SUBNET.new(1, 20, 0, '192.168.255.1'),
            EDNS0_EDE.new(15, 'no'), EDNS0_DAU.new({ 8, 13 }), EDNS0_UL.new(1),
            EDNS0_LLQ.new(1, 2, 3, 4, 5), EDNS0_LOCAL.new(65001, 'data'),
            EDNS0_TCP_KEEPALIVE.new(), EDNS0_SUBNET.new(2, 33, 0, '2001:db8:ffff::'),
        }
        return msg";
    let message = answer(body, &query("example.com.")).await;
    let message = Message::from_vec(&message.to_vec().unwrap()).unwrap();
    let script = "function Resolve(msg)
        local opt = msg.extra[1]
        assert(opt.udp_size == 1232 and opt.do_bit and opt.rtype == TypeOPT)
        local o = opt.option
        assert(o[1].cookie == '24a5ac1a012345ff')
        assert(o[2].sourcenetmask == 20 and o[2].address == '192.168.240.0', o[2].address)
        assert(o[3].infocode == 15 and o[3].extratext == 'no')
        assert(o[4].algcode[2] == 13 and o[5].lease == 1 and o[5].keylease == 0)
        assert(o[6].id == 4 and o[6].leaselife == 5)
        assert(o[7].option == 65001 and o[7].data == 'data' and o[8].timeout == 0)
        assert(o[9].address == '2001:db8:8000::', o[9].address)
    end";
    let result = run(script, &message).await;
    assert!(matches!(result, Ok(Answer::Drop)), "{result:?}");
}

#[tokio::test]
async fn edns_record() {
    let body = "
        msg:set_edns0(4096, true)
        local opt = msg:is_edns0()
        assert(opt.udp_size == 4096 and opt.do_bit and opt.version == 0)
        assert(opt.extended_rcode == 0 and opt.name == '.')
        opt.udp_size = 1232
        opt.do_bit = false
        opt.extended_rcode = 16
        assert(opt.extended_rcode == 16)
        opt.option = { EDNS0_EDE.new(15, 'blocked') }
        -- The same option, not a copy.
        opt.option[1].infocode = 17
        assert(OPT.new(2048).udp_size == 2048 and not OPT.new(2048).do_bit)
        assert(OPT.new(512, true).do_bit)
        return msg";
    let message = answer(body, &query("example.com.")).await;
    let edns = message.edns.as_ref().unwrap();
    assert_eq!((edns.max_payload(), edns.flags().dnssec_ok), (1232, false));
    assert_eq!(message.metadata.response_code, ResponseCode::BADSIG);
    let EdnsOption::Unknown(15, data) = edns.option(EdnsCode::from(15)).unwrap() else {
        panic!()
    };
    assert_eq!(data, b"\0\x11blocked");

    let body = "msg:set_edns0(512, false) msg.rcode = RcodeBADCOOKIE return msg";
    let message = answer(body, &query("example.com.")).await;
    let message = Message::from_vec(&message.to_vec().unwrap()).unwrap();
    assert_eq!(message.metadata.response_code, ResponseCode::BADCOOKIE);
}

#[tokio::test]
async fn knows_the_client() {
    check(
        "assert(ci.source_ip == '192.168.1.100' and ci.doh_path == '')
        assert(ci.tls_server_name == 'dns.example.com' and ci.listener == 'my-listener')
        assert(ci.tenant == 'acme')
        assert(not pcall(function() ci.listener = 'x' end))",
    )
    .await;
}

#[tokio::test]
async fn sandbox() {
    check(
        "assert(io == nil and os == nil and debug == nil and package == nil)
        assert(loadstring == nil and dofile == nil and loadfile == nil and load == nil)
        assert(require == nil and module == nil)
        assert(string.upper('hello') == 'HELLO' and math.floor(3.7) == 3)
        local t = {}
        table.insert(t, tostring(42))
        assert(t[1] == '42')
        local co = coroutine.wrap(function() coroutine.yield(1) end)
        assert(co() == 1)",
    )
    .await;
    let script = "function Resolve() assert(os.time() > 0) end";
    let result = run(script, &query("example.com.")).await;
    assert!(result.unwrap_err().contains("'os'"));
    let script = load(script, false, Arc::new(Upstream::default())).unwrap();
    let result = script.resolve(&query("example.com."), &client()).await;
    assert!(matches!(result, Ok(Answer::Drop)));
}

#[tokio::test]
async fn limits() {
    for body in [
        "while true do end",
        "while true do pcall(function() while true do end end) end",
        "while true do coroutine.resume(coroutine.create(function() while true do end end)) end",
    ] {
        let started = Instant::now();
        let script = format!("function Resolve() {body} end");
        let error = run(&script, &query("example.com.")).await.unwrap_err();
        assert!(error.contains("took too long"), "{error}");
        assert!(started.elapsed() < Duration::from_secs(3));
    }
    let script = "function Resolve() local t = {} while true do t[#t + 1] = ('x'):rep(#t) end end";
    let error = run(script, &query("example.com.")).await.unwrap_err();
    assert!(error.contains("memory"), "{error}");
}

#[tokio::test]
async fn waiting_is_not_the_scripts_time() {
    let upstream = Arc::new(Upstream {
        delay: TIME_LIMIT + Duration::from_millis(100),
        ..Default::default()
    });
    let script = "function Resolve(msg, ci)
        local answer = Resolvers[1]:resolve(msg, ci)
        for i = 1, 100000 do answer.id = msg.id end
        return answer
    end";
    let script = load(script, true, upstream.clone()).unwrap();
    // Both instances work at the same time.
    let started = Instant::now();
    let (query, client) = (query("example.com."), client());
    let (a, b) = tokio::join!(
        script.resolve(&query, &client),
        script.resolve(&query, &client)
    );
    assert!(a.is_ok() && b.is_ok(), "{a:?} {b:?}");
    assert!(started.elapsed() < TIME_LIMIT * 2);
    assert_eq!(upstream.hits.load(Ordering::Relaxed), 2);
}

#[tokio::test]
async fn survives_crashes() {
    let script = load(PASS, true, Arc::new(Upstream::default())).unwrap();
    for _ in 0..3 {
        let result = script.resolve(&query("panic.test."), &client()).await;
        assert!(result.unwrap_err().0.contains("crashed"));
    }
    let result = script.resolve(&query("example.com."), &client()).await;
    assert!(result.is_ok());
}

#[tokio::test]
async fn threads_end() {
    let upstream = Arc::new(Upstream::default());
    let script = load(PASS, true, upstream.clone()).unwrap();
    let before = Arc::strong_count(&upstream);
    assert!(before > 1);
    drop(script);
    for _ in 0..100 {
        if Arc::strong_count(&upstream) == 1 {
            return;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    panic!("the resolvers are still in use");
}
