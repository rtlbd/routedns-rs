//! A resolver that is a Lua script, with the interface of RouteDNS.

mod fields;
mod message;
#[cfg(test)]
mod tests;

use std::cell::{Cell, RefCell};
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::rc::Rc;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use anyhow::{Context, anyhow, ensure};
use async_trait::async_trait;
use hickory_proto::op::Message;
use mlua::{
    AnyUserData, Function, HookTriggers, Lua, LuaOptions, MultiValue, StdLib, UserData,
    UserDataMethods, Value, VmState,
};
use rdns_core::{Answer, ClientInfo, ResolveError, Resolver, UpstreamAnswer};
use tokio::runtime::Handle;
use tokio::sync::{mpsc, oneshot};

use message::{LuaClient, LuaError, LuaMsg, Msg};

/// Time that a script may take for one query, without waiting for resolvers.
const TIME_LIMIT: Duration = Duration::from_secs(1);
/// Memory of each instance.
const MEMORY_LIMIT: usize = 64 << 20;
/// How many instructions to run before looking at the time.
const CHECK_INTERVAL: u32 = 10_000;
/// Queries that wait for an instance.
const QUEUE: usize = 1000;

pub struct ScriptOptions {
    pub script: String,
    /// Queries that are handled at the same time, each in its own instance.
    pub concurrency: usize,
    /// Leave out everything that reaches files and programs.
    pub sandbox: bool,
}

/// Runs a script for each query. The instances have their own threads, so that
/// a slow script only holds up other queries of this resolver.
pub struct Script {
    id: String,
    jobs: mpsc::Sender<Job>,
}

struct Job {
    query: Message,
    client: ClientInfo,
    reply: oneshot::Sender<Result<Answer, String>>,
    runtime: Handle,
}

impl Script {
    /// Loads the script, which has to define the function `Resolve`.
    pub fn new(
        id: impl Into<String>,
        options: ScriptOptions,
        resolvers: Vec<Arc<dyn Resolver>>,
    ) -> anyhow::Result<Self> {
        let id = id.into();
        ensure!(options.concurrency > 0, "lua-concurrency must not be 0");
        let (jobs, queue) = mpsc::channel(QUEUE);
        let queue = Arc::new(Mutex::new(queue));
        let options = Arc::new(options);
        let mut loading = Vec::new();
        for _ in 0..options.concurrency {
            let (id, options) = (id.clone(), options.clone());
            let (resolvers, queue) = (resolvers.clone(), queue.clone());
            let (loaded, result) = std::sync::mpsc::channel();
            let run = move || match Instance::new(&id, &options, resolvers) {
                Ok(instance) => {
                    let _ = loaded.send(Ok(()));
                    drop(loaded);
                    instance.run(&queue);
                }
                Err(error) => {
                    // The error itself belongs to the thread.
                    let _ = loaded.send(Err(anyhow!(error.to_string())));
                }
            };
            std::thread::Builder::new().name("lua".into()).spawn(run)?;
            loading.push(result);
        }
        for result in loading {
            let result = result.recv().context("the script crashed")?;
            result.context("loading the script")?;
        }
        Ok(Self { id, jobs })
    }
}

#[async_trait]
impl Resolver for Script {
    fn id(&self) -> &str {
        &self.id
    }

    async fn resolve(&self, query: &Message, client: &ClientInfo) -> Result<Answer, ResolveError> {
        let fail = |error: &str| ResolveError(format!("{}: {error}", self.id));
        let (reply, answer) = oneshot::channel();
        let job = Job {
            query: query.clone(),
            client: client.clone(),
            reply,
            runtime: Handle::current(),
        };
        let sent = self.jobs.try_send(job);
        sent.map_err(|_| fail("too many queries wait for the script"))?;
        let answer = answer.await.map_err(|_| fail("the script crashed"))?;
        answer.map_err(|error| fail(&error))
    }
}

struct Instance {
    resolve: Function,
    limit: Limit,
    /// Where the query came from that is being handled.
    runtime: Rc<RefCell<Option<Handle>>>,
    /// Last, since it owns the others.
    _lua: Lua,
}

/// When the script has to be done.
#[derive(Clone)]
struct Limit(Rc<Cell<Instant>>);

impl Limit {
    fn restart(&self) {
        self.0.set(Instant::now() + TIME_LIMIT);
    }

    fn check(&self) -> mlua::Result<()> {
        if Instant::now() < self.0.get() {
            return Ok(());
        }
        Err(mlua::Error::runtime("the script took too long"))
    }
}

/// These catch errors, also the one of the time limit. A script that repeats
/// them would never end.
const RETHROW: &str = "
local check = ...
local function checked(...)
    check()
    return ...
end
for _, name in ipairs({ 'pcall', 'xpcall' }) do
    local call = _G[name]
    _G[name] = function(...) return checked(call(...)) end
end
if coroutine then
    local resume = coroutine.resume
    coroutine.resume = function(...) return checked(resume(...)) end
end
";

impl Instance {
    fn new(
        id: &str,
        options: &ScriptOptions,
        resolvers: Vec<Arc<dyn Resolver>>,
    ) -> Result<Self, mlua::Error> {
        let libraries = if options.sandbox {
            StdLib::TABLE | StdLib::STRING | StdLib::MATH
        } else {
            StdLib::ALL_SAFE
        };
        let lua = Lua::new_with(libraries, LuaOptions::new())?;
        lua.set_memory_limit(MEMORY_LIMIT)?;
        let globals = lua.globals();
        if options.sandbox {
            for name in [
                "dofile",
                "loadfile",
                "load",
                "loadstring",
                "module",
                "require",
            ] {
                globals.set(name, Value::Nil)?;
            }
        }
        let limit = Limit(Rc::new(Cell::new(Instant::now())));
        limit.restart();
        let check = limit.clone();
        let check = lua.create_function(move |_, ()| check.check())?;
        lua.load(RETHROW).set_name("=limits").call::<()>(check)?;
        let hook = limit.clone();
        let triggers = HookTriggers::new().every_nth_instruction(CHECK_INTERVAL);
        lua.set_global_hook(triggers, move |_, _| {
            hook.check().map(|()| VmState::Continue)
        })?;

        message::register(&lua)?;
        let runtime = Rc::new(RefCell::new(None));
        let resolvers = resolvers.into_iter().map(|resolver| LuaResolver {
            resolver,
            runtime: runtime.clone(),
            limit: limit.clone(),
        });
        globals.set("Resolvers", lua.create_sequence_from(resolvers)?)?;
        lua.load(&options.script)
            .set_name(format!("={id}"))
            .exec()?;
        let resolve = globals.get::<Option<Function>>("Resolve");
        let missing = || mlua::Error::runtime("there is no function Resolve");
        Ok(Self {
            resolve: resolve.ok().flatten().ok_or_else(missing)?,
            limit,
            runtime,
            _lua: lua,
        })
    }

    fn run(&self, queue: &Mutex<mpsc::Receiver<Job>>) {
        loop {
            let job = queue.lock().unwrap().blocking_recv();
            let Some(job) = job else { return };
            // The client may be gone by now.
            if job.reply.is_closed() {
                continue;
            }
            *self.runtime.borrow_mut() = Some(job.runtime);
            let answer = AssertUnwindSafe(|| self.answer(job.query, job.client));
            let answer = catch_unwind(answer).unwrap_or_else(|_| Err("the script crashed".into()));
            let _ = job.reply.send(answer);
        }
    }

    fn answer(&self, query: Message, client: ClientInfo) -> Result<Answer, String> {
        let query = LuaMsg(RefCell::new(Msg::from_message(query)?));
        self.limit.restart();
        let result = self.resolve.call::<MultiValue>((query, LuaClient(client)));
        let mut values = result.map_err(|error| error.to_string())?.into_iter();
        let (answer, error) = (values.next(), values.next());
        match error {
            None | Some(Value::Nil) => {}
            Some(Value::String(error)) => return Err(error.to_string_lossy()),
            Some(Value::UserData(error)) if error.is::<LuaError>() => {
                let error = error.borrow::<LuaError>().map_err(|e| e.to_string())?;
                return Err(error.0.clone());
            }
            Some(other) => {
                return Err(format!("Resolve returned {} as error", other.type_name()));
            }
        }
        let answer = match answer {
            None | Some(Value::Nil) => return Ok(Answer::Drop),
            Some(Value::UserData(answer)) if answer.is::<LuaMsg>() => answer,
            Some(other) => return Err(format!("Resolve returned {}", other.type_name())),
        };
        let answer = answer.borrow::<LuaMsg>().map_err(|e| e.to_string())?;
        let mut answer = answer.0.borrow_mut();
        let message = answer.to_message()?;
        // The script may have changed it for this client only.
        Ok(match answer.origin.take() {
            // Comparing the messages themselves would leave out the TTL.
            Some(origin) if origin.message().to_vec().ok() == message.to_vec().ok() => {
                Answer::Upstream(origin)
            }
            _ => Answer::Policy(message),
        })
    }
}

struct LuaResolver {
    resolver: Arc<dyn Resolver>,
    runtime: Rc<RefCell<Option<Handle>>>,
    limit: Limit,
}

impl LuaResolver {
    fn resolve(&self, query: &Message, client: &ClientInfo) -> Result<Option<Msg>, String> {
        let runtime = self.runtime.borrow().clone();
        let runtime = runtime.ok_or("resolvers can only be used in Resolve")?;
        let started = Instant::now();
        let answer = runtime.block_on(self.resolver.resolve(query, client));
        self.limit.0.set(self.limit.0.get() + started.elapsed());
        let (message, origin): (_, Option<UpstreamAnswer>) =
            match answer.map_err(|error| error.to_string())? {
                Answer::Drop => return Ok(None),
                Answer::Policy(message) => (message, None),
                Answer::Upstream(answer) => (answer.message().clone(), Some(answer)),
            };
        let mut message = Msg::from_message(message)?;
        message.origin = origin;
        Ok(Some(message))
    }
}

impl UserData for LuaResolver {
    fn add_methods<M: UserDataMethods<Self>>(methods: &mut M) {
        methods.add_method(
            "resolve",
            |lua, this, (query, client): (AnyUserData, AnyUserData)| {
                let query = query.borrow::<LuaMsg>()?.0.borrow().to_message();
                let query = query.map_err(mlua::Error::runtime)?;
                let client = client.borrow::<LuaClient>()?;
                Ok(match this.resolve(&query, &client.0) {
                    Ok(Some(answer)) => {
                        let answer = lua.create_userdata(LuaMsg(RefCell::new(answer)))?;
                        (Value::UserData(answer), Value::Nil)
                    }
                    Ok(None) => (Value::Nil, Value::Nil),
                    Err(error) => {
                        let error = lua.create_userdata(LuaError(error))?;
                        (Value::Nil, Value::UserData(error))
                    }
                })
            },
        );
    }
}
