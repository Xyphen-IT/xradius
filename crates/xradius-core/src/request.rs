//! The request handed to a policy, the outcome it returns, and the policy traits.

use std::collections::HashMap;
use std::future::Future;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::time::Instant;

use xradius_proto::{AttrId, Avp, Code, Dictionary, Value};

use crate::client::Client;

pub type LocalBoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + 'a>>;

/// An authenticated, decoded request.
#[derive(Debug, Clone)]
pub struct Request {
    pub code: Code,
    pub identifier: u8,
    pub authenticator: [u8; 16],
    pub src: SocketAddr,
    pub listener: Arc<str>,
    /// Policy selected for this request (client override, else listener default).
    pub policy: Arc<str>,
    pub client: Arc<Client>,
    pub dict: Arc<Dictionary>,
    /// Decoded attributes; User-Password is already decrypted.
    pub attributes: Vec<Avp>,
    pub received: Instant,
}

impl Request {
    fn id(&self, name: &str) -> Option<AttrId> {
        self.dict.attr(name).map(|d| d.id)
    }

    /// First value of the attribute named `name`.
    pub fn get(&self, name: &str) -> Option<&Value> {
        let id = self.id(name)?;
        self.attributes
            .iter()
            .find(|a| a.id == id)
            .map(|a| &a.value)
    }

    pub fn get_all(&self, name: &str) -> Vec<&Value> {
        match self.id(name) {
            Some(id) => self
                .attributes
                .iter()
                .filter(|a| a.id == id)
                .map(|a| &a.value)
                .collect(),
            None => Vec::new(),
        }
    }

    /// First value rendered as text (enumerated names resolved).
    pub fn get_string(&self, name: &str) -> Option<String> {
        let id = self.id(name)?;
        self.attributes
            .iter()
            .find(|a| a.id == id)
            .map(|a| a.value.display(&self.dict, id))
    }
}

/// What a policy decided.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Outcome {
    Accept(Vec<Avp>),
    Reject(Vec<Avp>),
    Challenge(Vec<Avp>),
    /// Accounting handled; send Accounting-Response.
    AccountingResponse(Vec<Avp>),
    /// Send nothing; the NAS will retry or fail over.
    Drop(String),
}

impl Outcome {
    pub fn label(&self) -> &'static str {
        match self {
            Outcome::Accept(_) => "accept",
            Outcome::Reject(_) => "reject",
            Outcome::Challenge(_) => "challenge",
            Outcome::AccountingResponse(_) => "accounting",
            Outcome::Drop(_) => "drop",
        }
    }
}

/// A policy instance. One instance lives on each worker thread, so it need not be `Send`.
pub trait Policy {
    fn handle<'a>(&'a self, req: &'a Request) -> LocalBoxFuture<'a, Outcome>;
}

/// Creates one policy instance per worker thread, on that thread.
pub trait PolicyFactory: Send + Sync {
    fn create(&self, worker: usize) -> Result<Box<dyn Policy>, String>;
}

/// Adapter so closures can serve as policies in tests and simple embeddings.
#[derive(Debug, Clone)]
pub struct FnPolicy<F>(pub F);

impl<F> Policy for FnPolicy<F>
where
    F: Fn(&Request) -> Outcome,
{
    fn handle<'a>(&'a self, req: &'a Request) -> LocalBoxFuture<'a, Outcome> {
        let out = (self.0)(req);
        Box::pin(async move { out })
    }
}

impl<F> PolicyFactory for FnPolicy<F>
where
    F: Fn(&Request) -> Outcome + Clone + Send + Sync + 'static,
{
    fn create(&self, _worker: usize) -> Result<Box<dyn Policy>, String> {
        Ok(Box::new(FnPolicy(self.0.clone())))
    }
}

/// Routes each policy name to the factory that implements it (static, Lua, ...).
#[derive(Clone, Default)]
pub struct PolicyRouter {
    factories: Vec<Arc<dyn PolicyFactory>>,
    routes: Arc<HashMap<String, usize>>,
}

impl std::fmt::Debug for PolicyRouter {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PolicyRouter")
            .field("routes", &self.routes)
            .finish_non_exhaustive()
    }
}

impl PolicyRouter {
    /// Routes `names` to `factory`. A later route for the same name wins.
    pub fn add(
        &mut self,
        names: impl IntoIterator<Item = String>,
        factory: Arc<dyn PolicyFactory>,
    ) {
        let idx = self.factories.len();
        self.factories.push(factory);
        let routes = Arc::make_mut(&mut self.routes);
        for n in names {
            routes.insert(n, idx);
        }
    }

    pub fn handles(&self, name: &str) -> bool {
        self.routes.contains_key(name)
    }
}

impl PolicyFactory for PolicyRouter {
    fn create(&self, worker: usize) -> Result<Box<dyn Policy>, String> {
        let instances = self
            .factories
            .iter()
            .map(|f| f.create(worker))
            .collect::<Result<Vec<_>, _>>()?;
        Ok(Box::new(Routed {
            instances,
            routes: self.routes.clone(),
        }))
    }
}

struct Routed {
    instances: Vec<Box<dyn Policy>>,
    routes: Arc<HashMap<String, usize>>,
}

impl Policy for Routed {
    fn handle<'a>(&'a self, req: &'a Request) -> LocalBoxFuture<'a, Outcome> {
        match self
            .routes
            .get(&*req.policy)
            .and_then(|&i| self.instances.get(i))
        {
            Some(p) => p.handle(req),
            None => {
                let reason = format!("no policy named {}", req.policy);
                Box::pin(async move { Outcome::Drop(reason) })
            }
        }
    }
}
