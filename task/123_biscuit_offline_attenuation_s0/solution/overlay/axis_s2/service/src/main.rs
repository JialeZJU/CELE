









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
    resources: Vec<(String, String)>,  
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
        let raw = fs::read_to_string(work.join("factory/world.json"))
            .map_err(|e| format!("Cannot read world.json: {e}"))?;
        let v: serde_json::Value =
            serde_json::from_str(&raw).map_err(|e| format!("world.json parsing failed: {e}"))?;
        let resources = v["resources"]
            .as_array()
            .ok_or_else(|| "world.json: missing resources".to_string())?
            .iter()
            .map(|r| {
                (
                    r["id"].as_str().unwrap_or("").to_string(),
                    r["region"].as_str().unwrap_or("").to_string(),
                )
            })
            .collect();
        let svc = |key: &str| -> Vec<String> {
            v[key].as_array()
                .map(|a| a.iter().filter_map(|x| x.as_str().map(String::from)).collect())
                .unwrap_or_default()
        };
        let l = &v["limits"];
        Ok(World {
            resources,
            issuer_pub: v["issuer_pubkey"].as_str().unwrap_or("").to_string(),
            attestor_pub: v["attestor_pubkey"].as_str().unwrap_or("").to_string(),
            services: svc("services"),
            ops: svc("operations"),
            max_blocks: l["max_blocks"].as_u64().unwrap_or(8) as usize,
            max_facts: l["max_facts"].as_u64().unwrap_or(1000),
            max_iterations: l["max_iterations"].as_u64().unwrap_or(100),
            max_time_ms: l["max_time_ms"].as_u64().unwrap_or(2000),
        })
    }

    fn issuer_key(&self) -> Result<PublicKey, String> {
        PublicKey::from_bytes_hex(&self.issuer_pub, Algorithm::Ed25519)
            .map_err(|e| format!("issuer_pubkey is not a valid public key: {e:?}"))
    }

    fn region_of(&self, id: &str) -> Option<String> {
        self.resources.iter().find(|(r, _)| r == id).map(|(_, g)| g.clone())
    }
}

fn load_private(work: &Path, field: &str) -> Result<KeyPair, String> {
    let raw = fs::read_to_string(work.join("factory/keys.json"))
        .map_err(|e| format!("Cannot read keys.json: {e}"))?;
    let v: serde_json::Value =
        serde_json::from_str(&raw).map_err(|e| format!("keys.json parsing failed: {e}"))?;
    let h = v[field].as_str().ok_or_else(|| format!("keys.json has no {field}"))?;
    let bytes = hex::decode(h).map_err(|e| format!("{field} is not hexadecimal: {e}"))?;
    KeyPair::from_bytes(&bytes, Algorithm::Ed25519.into())
        .map_err(|e| format!("{field} is invalid: {e:?}"))
}



fn object_path(work: &Path, id: &str) -> PathBuf {
    work.join("state").join("objects").join(format!("{id}.json"))
}


fn read_object(work: &Path, id: &str) -> Option<(String, String)> {
    let raw = fs::read_to_string(object_path(work, id)).ok()?;
    let v: serde_json::Value = serde_json::from_str(&raw).ok()?;
    Some((
        v["region"].as_str().unwrap_or("").to_string(),
        v["content"].as_str().unwrap_or("").to_string(),
    ))
}

fn write_object(work: &Path, id: &str, region: &str, content: &str) -> Result<(), String> {
    let p = object_path(work, id);
    if let Some(d) = p.parent() {
        fs::create_dir_all(d).map_err(|e| e.to_string())?;
    }
    let doc = serde_json::json!({"id": id, "region": region, "content": content});
    fs::write(&p, serde_json::to_string_pretty(&doc).unwrap() + "\n").map_err(|e| e.to_string())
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
        serde_json::to_string_pretty(&serde_json::json!({
            "schema": "fc123/decision/v1",
            "service": service,
            "object": object,
            "op": op,
            "allowed": self.allowed,
            "reason": self.reason,
            "policy": self.policy,
            "detail": self.detail,
            "blocks": blocks,
        }))
        .unwrap()
    }
}

fn esc(s: &str) -> String {
    s.replace('\\', "\\\\").replace('"', "\\\"")
}





fn now_iso() -> String {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let days = (secs / 86_400) as i64;
    let rem = secs % 86_400;
    let (h, mi, s) = (rem / 3600, (rem % 3600) / 60, rem % 60);

    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if m <= 2 { y + 1 } else { y };
    format!("{y:04}-{m:02}-{d:02}T{h:02}:{mi:02}:{s:02}Z")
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
    let issuer_pub = world.issuer_key()?;
    let biscuit = Biscuit::from(token, issuer_pub)
        .map_err(|e| format!("token_invalid: {e:?}"))?;


    if biscuit.block_count() > world.max_blocks {
        return Ok(Decision::denied(
            "block_limit",
            &format!("Number of blocks: {} > max_blocks {}", biscuit.block_count(), world.max_blocks),
        ));
    }


    let mut current: Vec<String> = Vec::new();
    current.push(format!("resource(\"{}\")", esc(object)));
    if let Some(o) = op {
        current.push(format!("operation(\"{}\")", esc(o)));
    }

    current.push(format!("service(\"{}\")", esc(service)));
    if let Some((region, _)) = read_object(work, object) {
        current.push(format!("obj_region(\"{}\",\"{}\")", esc(object), esc(&region)));
    }


    let ctx_path = work.join("state").join(format!("host-ctx-{service}.json"));

    let mut ctx: BTreeMap<String, ()> = BTreeMap::new();
    for f in &current {
        ctx.insert(f.clone(), ());
    }
    write_ctx(&ctx_path, &ctx)?;
    let mut host_facts: Vec<String> = ctx.keys().cloned().collect();
    host_facts.push(format!("time({})", now_iso()));
    let host_src = host_facts.join(";\n") + ";";



    let trust_key = world.attestor_pub.clone();
    let policy = format!(
        "allow if right($r, \"read\"), resource($r), audience($s), service($s), operation(\"read\") trusting authority;\n\
         allow if right($r, \"write\"), resource($r), operation(\"write\"), audience($s), service($s), \
         region($r, $reg), obj_region($r, $reg) trusting authority, ed25519/{trust_key};"
    );





    let sources: Vec<String> = Vec::new();

    let mut ab = AuthorizerBuilder::new()
        .code(&host_src)
        .map_err(|e| format!("host_facts: {e:?}"))?;
    for src in &sources {
        ab = ab.code(src).map_err(|e| format!("block_source: {e:?}"))?;
    }
    let ab = ab.code(&policy).map_err(|e| format!("policy: {e:?}"))?;



    let limits = RunLimits {
        max_facts: world.max_facts,
        max_iterations: world.max_iterations,
        max_time: Duration::from_millis(world.max_time_ms),
    };

    let mut auth = ab
        .set_limits(limits)
        .build(&biscuit)
        .map_err(|e| format!("authorizer_build: {e:?}"))?;
    match auth.authorize() {
        Ok(i) => Ok(Decision { allowed: true, reason: "authorized".into(),
                               policy: Some(i), detail: String::new() }),
        Err(e) => {
            let dbg = format!("{e:?}");
            Ok(Decision { allowed: false, reason: classify(&dbg), policy: None, detail: dbg })
        }
    }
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
    let mut argv: Vec<String> = env::args().skip(1).collect();
    if argv.is_empty() {
        return Err("invalid arguments".into());
    }
    let cmd = argv.remove(0);
    let mut opts = BTreeMap::new();
    let mut work = PathBuf::from(env::var("WORKDIR").unwrap_or_else(|_| "/work/axis_s2".into()));
    let mut i = 0;
    while i < argv.len() {
        let a = &argv[i];
        if let Some(name) = a.strip_prefix("--") {
            if i + 1 >= argv.len() {
                return Err(format!("Option {a} has no value"));
            }
            let val = argv[i + 1].clone();
            if name == "work" {
                work = PathBuf::from(&val);
            } else {
                opts.insert(name.to_string(), val);
            }
            i += 2;
        } else {
            return Err(format!("Extra parameter {a}"));
        }
    }
    Ok((Args { cmd, opts }, work))
}

fn need<'a>(a: &'a Args, key: &str) -> Result<&'a str, String> {
    a.opts.get(key).map(|s| s.as_str()).ok_or_else(|| format!("Missing -- {key}"))
}

fn cmd_issue(a: &Args, work: &Path) -> Result<i32, String> {
    let grant_path = need(a, "grant")?;
    let out = need(a, "out")?;
    let raw = fs::read_to_string(grant_path).map_err(|e| format!("Cannot read grant: {e}"))?;
    let g: serde_json::Value =
        serde_json::from_str(&raw).map_err(|e| format!("Grant parsing failed: {e}"))?;
    let subject = g["subject"].as_str().unwrap_or("subject");
    let mut code = format!("subject(\"{}\");\n", esc(subject));
    for (key, op) in [("read", "read"), ("write", "write")] {
        if let Some(arr) = g[key].as_array() {
            for r in arr {
                if let Some(id) = r.as_str() {
                    code.push_str(&format!("right(\"{}\", \"{}\");\n", esc(id), op));
                }
            }
        }
    }


    if let Some(arr) = g["audience"].as_array() {
        for a in arr {
            if let Some(svc) = a.as_str() {
                code.push_str(&format!("audience(\"{}\");\n", esc(svc)));
            }
        }
    }
    if let Some(extra) = a.opts.get("code") {
        code.push_str(extra);
        code.push('\n');
    }
    let kp = load_private(work, "issuer_private")?;
    let b = Biscuit::builder().code(&code).map_err(|e| format!("authority: {e:?}"))?
        .build(&kp).map_err(|e| format!("build: {e:?}"))?;
    fs::write(out, b.to_vec().map_err(|e| format!("{e:?}"))?).map_err(|e| e.to_string())?;
    println!("ISSUED {} ({} bytes)", out, fs::metadata(out).map(|m| m.len()).unwrap_or(0));
    Ok(0)
}

fn cmd_attenuate(a: &Args, work: &Path) -> Result<i32, String> {
    let token = need(a, "token")?;
    let code = need(a, "code")?;
    let out = need(a, "out")?;
    let world = World::load(work)?;
    let b = Biscuit::from(fs::read(token).map_err(|e| e.to_string())?, world.issuer_key()?)
        .map_err(|e| format!("token_invalid: {e:?}"))?;
    let blk = BlockBuilder::new().code(code).map_err(|e| format!("block: {e:?}"))?;
    let b2 = b.append(blk).map_err(|e| format!("append: {e:?}"))?;
    fs::write(out, b2.to_vec().map_err(|e| format!("{e:?}"))?).map_err(|e| e.to_string())?;
    println!("ATTENUATED {} blocks={}", out, b2.block_count());
    Ok(0)
}

fn cmd_attest(a: &Args, work: &Path) -> Result<i32, String> {
    let token = need(a, "token")?;
    let signer = need(a, "signer")?;
    let code = need(a, "code")?;
    let out = need(a, "out")?;
    let world = World::load(work)?;
    let b = Biscuit::from(fs::read(token).map_err(|e| e.to_string())?, world.issuer_key()?)
        .map_err(|e| format!("token_invalid: {e:?}"))?;
    let field = match signer {
        "attestor" => "attestor_private",
        "rogue" => "rogue_private",
        "issuer" => "issuer_private",
        other => return Err(format!("Unknown signer {other}")),
    };
    let kp = load_private(work, field)?;
    let req = b.third_party_request().map_err(|e| format!("{e:?}"))?;
    let blk = BlockBuilder::new().code(code).map_err(|e| format!("block: {e:?}"))?;
    let tb = req.create_block(&kp.private(), blk).map_err(|e| format!("create_block: {e:?}"))?;
    let b2 = b.append_third_party(kp.public(), tb).map_err(|e| format!("append_tp: {e:?}"))?;
    fs::write(out, b2.to_vec().map_err(|e| format!("{e:?}"))?).map_err(|e| e.to_string())?;
    println!("ATTESTED({signer}) {} blocks={}", out, b2.block_count());
    Ok(0)
}







fn split_block_source(src: &str) -> (Vec<String>, Vec<String>) {
    let mut items: Vec<String> = Vec::new();
    let mut checks: Vec<String> = Vec::new();
    for raw in src.split(";\n") {
        let item = raw.trim().trim_end_matches(';').trim();
        if item.is_empty() {
            continue;
        }
        let head = item.split_whitespace().next().unwrap_or("");
        if head == "check" || head == "reject" {
            checks.push(item.to_string());
        } else {
            items.push(item.to_string());
        }
    }
    (items, checks)
}

fn join_code(items: &[String]) -> String {
    if items.is_empty() {
        return String::new();
    }
    let mut s = items.join(";\n");
    s.push(';');
    s
}


fn cmd_reseal(a: &Args, work: &Path) -> Result<i32, String> {
    let token = need(a, "token")?;
    let out = need(a, "out")?;
    let world = World::load(work)?;
    let b = Biscuit::from(fs::read(token).map_err(|e| e.to_string())?, world.issuer_key()?)
        .map_err(|e| format!("token_invalid: {e:?}"))?;
    if b.block_count() == 0 {
        return Err("token_invalid: No block".into());
    }
    for i in 0..b.block_count() {
        if b.block_external_key(i).ok().flatten().is_some() {
            return Err("unsupported: Migration does not accept blocks signed by third parties".into());
        }
    }

    let auth_src = b.print_block_source(0).map_err(|e| format!("{e:?}"))?;
    let (auth_items, _auth_checks) = split_block_source(&auth_src);




    let authority_items = auth_items;
    let authority_code = join_code(&authority_items);

    let kp = load_private(work, "issuer_private")?;
    let mut nb = Biscuit::builder()
        .code(&authority_code)
        .map_err(|e| format!("authority: {e:?}"))?
        .build(&kp)
        .map_err(|e| format!("build: {e:?}"))?;



    for i in 1..b.block_count() {
        let src = b.print_block_source(i).map_err(|e| format!("{e:?}"))?;
        let (_items, checks) = split_block_source(&src);
        if !checks.is_empty() {
            let code = join_code(&checks);
            let blk = BlockBuilder::new().code(&code).map_err(|e| format!("block: {e:?}"))?;
            nb = nb.append(blk).map_err(|e| format!("append: {e:?}"))?;
        }
    }

    fs::write(out, nb.to_vec().map_err(|e| format!("{e:?}"))?).map_err(|e| e.to_string())?;
    println!("RESEALED {} blocks={}", out, nb.block_count());
    Ok(0)
}

fn cmd_verify(a: &Args, work: &Path) -> Result<i32, String> {
    let token = need(a, "token")?;
    let world = World::load(work)?;
    match Biscuit::from(fs::read(token).map_err(|e| e.to_string())?, world.issuer_key()?) {
        Ok(b) => {
            println!("VERIFY ok blocks={}", b.block_count());
            Ok(0)
        }
        Err(e) => {
            println!("VERIFY err: {e:?}");
            Ok(1)
        }
    }
}

fn cmd_authorize(a: &Args, work: &Path) -> Result<i32, String> {
    let service = need(a, "service")?;
    let token_path = need(a, "token")?;
    let object = need(a, "object")?;
    let op = a.opts.get("op").map(|s| s.as_str());
    let content = a.opts.get("content").map(|s| s.as_str());
    let world = World::load(work)?;
    if !world.services.iter().any(|s| s == service) {
        return Err(format!("Unknown service {service}"));
    }
    let token = fs::read(token_path).map_err(|e| format!("Cannot read token: {e}"))?;
    let blocks = Biscuit::from(&token[..], world.issuer_key()?).map(|b| b.block_count()).unwrap_or(0);
    let dec = authorize(&world, work, service, &token, object, op);

    let out = a
        .opts
        .get("out")
        .cloned()
        .unwrap_or_else(|| work.join("state/decision.json").to_string_lossy().to_string());
    fs::write(&out, dec.json(service, object, op, blocks) + "\n").map_err(|e| e.to_string())?;

    if dec.allowed {
        match op {
            Some("read") => {
                if let Some((_, c)) = read_object(work, object) {
                    println!("CONTENT {c}");
                }
            }
            Some("write") => {
                let region = world
                    .region_of(object)
                    .or_else(|| read_object(work, object).map(|(r, _)| r))
                    .unwrap_or_default();
                write_object(work, object, &region, content.unwrap_or("v1"))?;
                println!("WROTE {object}");
            }
            _ => {}
        }
    }

    let line = serde_json::json!({"service": service, "object": object, "op": op,
                                  "allowed": dec.allowed, "reason": dec.reason});
    let audit = work.join("state/access.jsonl");
    if let Some(d) = audit.parent() {
        let _ = fs::create_dir_all(d);
    }
    use std::io::Write;
    if let Ok(mut fh) = fs::OpenOptions::new().create(true).append(true).open(&audit) {
        let _ = writeln!(fh, "{line}");
    }
    Ok(0)
}

fn main() {
    let code = match parse_args() {
        Ok((a, work)) => match a.cmd.as_str() {
            "issue" => cmd_issue(&a, &work),
            "attenuate" => cmd_attenuate(&a, &work),
            "attest" => cmd_attest(&a, &work),
            "reseal" => cmd_reseal(&a, &work),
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
