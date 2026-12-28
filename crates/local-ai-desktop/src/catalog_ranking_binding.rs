//! Explicit metadata-only ranking through the already selected vector client.
//! This carries no tool authority, launches no model and reads no ambient paths.
use crate::semantic_finder::{self, Document, Ranking};
use local_ai_tools::vector_connector::VectorClient;
use std::{cell::RefCell, marker::PhantomData, rc::Rc, sync::Arc};

#[derive(Clone, Debug)]
pub enum CatalogRankingBinding {
    Disabled,
    Client(Arc<VectorClient>),
}

impl CatalogRankingBinding {
    pub fn identity(&self) -> local_ai_core::Sha256Digest {
        let value = match self {
            Self::Disabled => {
                serde_json::json!({"schema":"local-ai.catalog-ranking.v1","mode":"disabled"})
            }
            Self::Client(client) => {
                serde_json::json!({"schema":"local-ai.catalog-ranking.v1","mode":"selected_vector_client",
                "client_sha256":client.configuration_identity(),"embedding_sha256":semantic_finder::EMBEDDING_SHA256})
            }
        };
        local_ai_core::Sha256Digest::hash(
            &serde_json::to_vec(&value).expect("fixed identity is serializable"),
        )
    }
}

// Credentials stay opaque. Equality uses exact configuration identity, so a
// reopened identical client survives recovery without treating endpoint alone
// as authentication identity.
impl PartialEq for CatalogRankingBinding {
    fn eq(&self, other: &Self) -> bool {
        match (self, other) {
            (Self::Disabled, Self::Disabled) => true,
            (Self::Client(a), Self::Client(b)) => {
                a.configuration_identity() == b.configuration_identity()
            }
            _ => false,
        }
    }
}
impl Eq for CatalogRankingBinding {}

thread_local! {
    static SELECTED: RefCell<Option<CatalogRankingBinding>> = const { RefCell::new(None) };
}
pub struct Scope {
    prior: Option<CatalogRankingBinding>,
    _thread: PhantomData<Rc<()>>,
}
pub fn enter(binding: Option<CatalogRankingBinding>) -> Scope {
    let prior = SELECTED.with(|slot| slot.replace(binding));
    Scope {
        prior,
        _thread: PhantomData,
    }
}
impl Drop for Scope {
    fn drop(&mut self) {
        SELECTED.with(|slot| slot.replace(self.prior.take()));
    }
}
pub fn current() -> Option<CatalogRankingBinding> {
    SELECTED.with(|slot| slot.borrow().clone())
}
pub fn configured_override() -> Option<bool> {
    current().map(|binding| matches!(binding, CatalogRankingBinding::Client(_)))
}
pub fn rank(domain: &str, query: &str, documents: &[Document]) -> Result<Ranking, String> {
    match current() {
        Some(CatalogRankingBinding::Client(client)) => {
            semantic_finder::rank_with_client(&client, domain, query, documents)
        }
        Some(CatalogRankingBinding::Disabled) => {
            Err("Catalog ranking is disabled for this session".into())
        }
        None => semantic_finder::rank(domain, query, documents),
    }
}

#[derive(Clone)]
pub struct CapturedScope(Option<CatalogRankingBinding>);
impl CapturedScope {
    pub fn capture() -> Self {
        Self(current())
    }
    pub fn run<T>(&self, work: impl FnOnce() -> T) -> T {
        let _scope = enter(self.0.clone());
        work()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use local_ai_core::Sha256Digest;
    use serde_json::{Value, json};
    use std::{
        io::{Read, Write},
        net::TcpListener,
        thread,
    };

    #[test]
    fn identity_is_stable_for_the_exact_client_configuration_and_redacts_credentials() {
        let address = "127.0.0.1:31337".parse().unwrap();
        let a = VectorClient::loopback_http(address, "fixture-opaque-one".into()).unwrap();
        let b = VectorClient::loopback_http(address, "fixture-opaque-one".into()).unwrap();
        let changed = VectorClient::loopback_http(address, "fixture-opaque-two".into()).unwrap();
        assert_eq!(a.configuration_identity(), b.configuration_identity());
        assert_ne!(a.configuration_identity(), changed.configuration_identity());
        assert!(!format!("{a:?}").contains("fixture-opaque-one"));
        let a = CatalogRankingBinding::Client(Arc::new(a));
        let b = CatalogRankingBinding::Client(Arc::new(b));
        assert_eq!(a.identity(), b.identity());
        assert_ne!(a.identity(), CatalogRankingBinding::Disabled.identity());
        assert_eq!(a, a.clone());
    }

    #[test]
    fn disabled_scope_never_inherits_and_worker_capture_restores() {
        let before = current();
        {
            let _scope = enter(Some(CatalogRankingBinding::Disabled));
            assert_eq!(configured_override(), Some(false));
            assert!(!crate::cumulative_catalog_discovery::configured());
            assert!(
                rank("tools", "read files", &[])
                    .unwrap_err()
                    .contains("disabled")
            );
            let captured = CapturedScope::capture();
            thread::spawn(move || {
                assert_eq!(current(), None);
                captured.run(|| assert_eq!(configured_override(), Some(false)));
                assert_eq!(current(), None);
            })
            .join()
            .unwrap();
        }
        assert_eq!(current(), before);
    }

    #[test]
    fn selected_client_routes_tools_and_skills_with_exact_scope_and_warming() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let client = Arc::new(
            VectorClient::loopback_http(
                listener.local_addr().unwrap(),
                "fixture-selected-client".into(),
            )
            .unwrap(),
        );
        let server = thread::spawn(move || {
            let mut domains = Vec::new();
            for ready in [true, false] {
                let (mut stream, _) = listener.accept().unwrap();
                stream
                    .set_read_timeout(Some(std::time::Duration::from_secs(5)))
                    .unwrap();
                let mut header = Vec::new();
                while !header.ends_with(b"\r\n\r\n") {
                    let mut b = [0];
                    stream.read_exact(&mut b).unwrap();
                    header.push(b[0]);
                    assert!(header.len() < 65536);
                }
                let header = String::from_utf8(header).unwrap();
                assert!(header.starts_with("POST /v1/vector/catalog "));
                assert!(
                    header
                        .to_ascii_lowercase()
                        .contains("authorization: bearer fixture-selected-client")
                );
                let length = header
                    .lines()
                    .find_map(|line| {
                        line.to_ascii_lowercase()
                            .strip_prefix("content-length: ")
                            .map(str::to_owned)
                    })
                    .unwrap()
                    .parse()
                    .unwrap();
                let mut bytes = vec![0; length];
                stream.read_exact(&mut bytes).unwrap();
                let body: Value = serde_json::from_slice(&bytes).unwrap();
                domains.push(body["domain"].clone());
                assert_eq!(body["documents"].as_array().unwrap().len(), 1);
                let doc = &body["documents"][0];
                assert_eq!(
                    doc["sha256"],
                    json!(Sha256Digest::hash(doc["text"].as_str().unwrap().as_bytes()))
                );
                let response = json!({"version":1,"request_sha256":Sha256Digest::hash(&bytes),
                    "embedding_sha256":semantic_finder::EMBEDDING_SHA256,"ready":ready,"indexed_documents":if ready {1}else{0},
                    "candidates":if ready {json!([{"reference":doc["reference"],"sha256":doc["sha256"],"cosine":0.9}])}else{json!([])}});
                let raw = serde_json::to_vec(&response).unwrap();
                write!(stream,"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",raw.len()).unwrap();
                stream.write_all(&raw).unwrap();
            }
            domains
        });
        let before = current();
        {
            let binding = CatalogRankingBinding::Client(client);
            let _scope = enter(Some(binding.clone()));
            assert!(crate::cumulative_catalog_discovery::configured());
            let docs = [Document::new(
                "file.read".into(),
                "Read native Ω files".into(),
            )];
            let ranking =
                crate::cumulative_catalog_discovery::rank("tools", "read files", &docs).unwrap();
            assert_eq!(ranking.candidates[0].reference, "file.read");
            {
                let _disabled = enter(Some(CatalogRankingBinding::Disabled));
                assert!(!crate::cumulative_catalog_discovery::configured());
            }
            assert_eq!(current(), Some(binding));
            let captured = CapturedScope::capture();
            let warming = thread::spawn(move || {
                captured.run(|| {
                    crate::cumulative_catalog_discovery::rank("skills", "manage project", &docs)
                        .unwrap()
                })
            })
            .join()
            .unwrap();
            assert_eq!(warming.status["ready"], false);
            assert!(warming.candidates.is_empty());
        }
        assert_eq!(current(), before);
        assert_eq!(
            server.join().unwrap(),
            vec![json!("tools"), json!("skills")]
        );
    }
}
