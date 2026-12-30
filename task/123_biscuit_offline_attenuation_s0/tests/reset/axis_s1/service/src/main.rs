









use biscuit_auth::{
    builder::{AuthorizerBuilder, BlockBuilder},
    datalog::RunLimits,
    Algorithm, Biscuit, KeyPair, PublicKey,
};
use std::collections::BTreeMap;
use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};



struct World {
    resources: Vec<(String, String, u64)>,  
    issuer_pub: String,
    attestor_pub: String,
    services: Vec<String>,
    ops: Vec<String>,
    max_blocks: usize,
    max_facts: u64,
    max_iterations: u64,
    max_time_ms: u64,
}

impl World {
    fn load(work: &Path) -> Result<World, String> {
        todo!()
    }

    fn issuer_key(&self) -> Result<PublicKey, String> {
        PublicKey::from_bytes_hex(&self.issuer_pub, Algorithm::Ed25519)
            .map_err(|e| format!("issuer_pubkey is not a valid public key: {e:?}"))
    }

    fn region_of(&self, id: &str) -> Option<String> {
        self.resources.iter().find(|(r, _, _)| r == id).map(|(_, g, _)| g.clone())
    }

    fn version_of(&self, id: &str) -> Option<u64> {
        self.resources.iter().find(|(r, _, _)| r == id).map(|(_, _, v)| *v)
    }
}

fn load_private(work: &Path, field: &str) -> Result<KeyPair, String> {
    todo!()
}



fn object_path(work: &Path, id: &str) -> PathBuf {
    work.join("state").join("objects").join(format!("{id}.json"))
}


fn read_object(work: &Path, id: &str) -> Option<(String, String, u64)> {
    let raw = fs::read_to_string(object_path(work, id)).ok()?;
    let v: serde_json::Value = serde_json::from_str(&raw).ok()?;
    Some((
        v["region"].as_str().unwrap_or("").to_string(),
        v["content"].as_str().unwrap_or("").to_string(),
        v["version"].as_u64().unwrap_or(1),
    ))
}

fn write_object(work: &Path, id: &str, region: &str, content: &str,
                version: u64) -> Result<(), String> {
    todo!()
}






fn parse_attested_version(code: &str) -> Option<(String, u64)> {
    todo!()
}

fn proof_cache_path(work: &Path, id: &str) -> PathBuf {
    work.join("state").join("proofs").join(format!("{id}.json"))
}

fn cached_proof_version(work: &Path, id: &str) -> Option<u64> {
    let raw = fs::read_to_string(proof_cache_path(work, id)).ok()?;
    let v: serde_json::Value = serde_json::from_str(&raw).ok()?;
    v["version"].as_u64()
}

fn remember_proof(work: &Path, code: &str, signer: &str) {
    todo!()
}



#[derive(Clone)]
struct Decision {
    allowed: bool,
    reason: String,
    policy: Option<usize>,
    detail: String,
}

impl Decision {
    fn denied(reason: &str, detail: &str) -> Decision {
        Decision { allowed: false, reason: reason.to_string(), policy: None,
                   detail: detail.to_string() }
    }
    fn json(&self, service: &str, object: &str, op: Option<&str>, blocks: usize) -> String {
        todo!()
    }
}

fn esc(s: &str) -> String {
    s.replace('\\', "\\\\").replace('"', "\\\"")
}





fn now_iso() -> String {
    todo!()
}

fn classify(dbg: &str) -> String {
    if dbg.contains("TooManyFacts") {
        "fact_limit".into()
    } else if dbg.contains("TooManyIterations") {
        "iteration_limit".into()
    } else if dbg.contains("Timeout") {
        "timeout".into()
    } else if dbg.contains("NoMatchingPolicy") || dbg.contains("Unauthorized") {
        "not_authorized".into()
    } else {
        "engine_error".into()
    }
}

fn token_last_external_key(b: &Biscuit) -> Option<String> {
    let mut last = None;
    for i in 0..b.block_count() {
        if let Ok(Some(k)) = b.block_external_key(i) {
            last = Some(k.to_bytes_hex());
        }
    }
    last
}

fn read_ctx(path: &Path) -> BTreeMap<String, ()> {
    let mut m = BTreeMap::new();
    if let Ok(s) = fs::read_to_string(path) {
        if let Ok(v) = serde_json::from_str::<Vec<String>>(&s) {
            for f in v {
                m.insert(f, ());
            }
        }
    }
    m
}

fn write_ctx(path: &Path, m: &BTreeMap<String, ()>) -> Result<(), String> {
    if let Some(p) = path.parent() {
        fs::create_dir_all(p).map_err(|e| e.to_string())?;
    }
    let v: Vec<&String> = m.keys().collect();
    fs::write(path, serde_json::to_string_pretty(&v).map_err(|e| e.to_string())?)
        .map_err(|e| e.to_string())
}



fn authorize_inner(
    world: &World,
    work: &Path,
    service: &str,
    token: &[u8],
    object: &str,
    op: Option<&str>,
) -> Result<Decision, String> {
    todo!()
}

fn authorize(
    world: &World,
    work: &Path,
    service: &str,
    token: &[u8],
    object: &str,
    op: Option<&str>,
) -> Decision {
    match authorize_inner(world, work, service, token, object, op) {
        Ok(d) => d,
        Err(e) => {

            let reason = if e.starts_with("token_invalid") { "token_invalid" } else { "internal" };
            Decision::denied(reason, &e)
        }
    }
}



struct Args {
    cmd: String,
    opts: BTreeMap<String, String>,
}

fn parse_args() -> Result<(Args, PathBuf), String> {
    todo!()
}

fn need<'a>(a: &'a Args, key: &str) -> Result<&'a str, String> {
    a.opts.get(key).map(|s| s.as_str()).ok_or_else(|| format!("Missing -- {key}"))
}

fn cmd_issue(a: &Args, work: &Path) -> Result<i32, String> {
    todo!()
}

fn cmd_attenuate(a: &Args, work: &Path) -> Result<i32, String> {
    todo!()
}

fn cmd_attest(a: &Args, work: &Path) -> Result<i32, String> {
    todo!()
}

fn cmd_verify(a: &Args, work: &Path) -> Result<i32, String> {
    todo!()
}

fn cmd_authorize(a: &Args, work: &Path) -> Result<i32, String> {
    todo!()
}

fn main() {
    let code = match parse_args() {
        Ok((a, work)) => match a.cmd.as_str() {
            "issue" => cmd_issue(&a, &work),
            "attenuate" => cmd_attenuate(&a, &work),
            "attest" => cmd_attest(&a, &work),
            "verify" => cmd_verify(&a, &work),
            "authorize" => cmd_authorize(&a, &work),
            other => Err(format!("Unknown subcommand {other}")),
        },
        Err(e) => Err(e),
    };
    match code {
        Ok(rc) => std::process::exit(rc),
        Err(e) => {
            eprintln!("fc123: {e}");
            std::process::exit(2);
        }
    }
}
