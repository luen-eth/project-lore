//! Typed, target-side Gateway operations. This is deliberately not a generic
//! HTTP proxy: consent names exact resources and a finite set of operations.
//! Credentials stay in Lore. External task runs can call only this adapter.
use std::{sync::Arc, time::Instant};
use anyhow::{Result, bail};
use base64::Engine;
use lore_gateway::{node::{CapabilityGrant, Node}, protocol::capabilities::{Call, Capability, Resource, ResourceKind}};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use crate::{db::Db, ops::{self, Guard, OpsRequest}, taskrunner::TaskRunner, vault::VaultKey};

pub const TASK_ANSWER_SEQ: i64 = i64::MAX - 1;

#[derive(Debug, Deserialize, rmcp::schemars::JsonSchema)]
pub struct TaskOperationArgs {
    /// Session returned by hello for this isolated Gateway task.
    pub session_id: String,
    /// One of the operations listed in this run's approval.
    pub capability: String,
    /// Exact kind:id resource listed in the grant, for example github:owner/repository.
    pub resource: String,
    /// Typed arguments for the operation (action, path, message, and so on).
    pub arguments: Option<Value>,
}

pub async fn task_operation(
    db:&Db, vault:Option<&VaultKey>, guard:&Guard, runner:Option<&Arc<TaskRunner>>,
    scope:&crate::runscope::RunScope, args:TaskOperationArgs,
)->Result<Value> {
    let binding=scope.gateway.as_ref().ok_or_else(||anyhow::anyhow!("this tool is only available inside an approved Gateway task"))?;
    let grant=binding.check_agent(db,&scope.agent)?;
    let call=Call {
        capability:Capability::parse(&args.capability).map_err(|_|anyhow::anyhow!("unknown capability"))?,
        resource:Resource::parse(&args.resource).map_err(|_|anyhow::anyhow!("invalid resource"))?,
        arguments:args.arguments.unwrap_or(Value::Null),
    };
    let node=Node::open(&db.data_dir().join("gateway-node.sqlite")).map_err(|_|anyhow::anyhow!("Gateway unavailable"))?;
    execute(db,vault,guard,runner,&node,&grant,&call,Some(&scope.agent)).await
}

/// The binding stored with a run token. No credential and no cached copy of
/// a grant: revocation and resource removals are read from local consent.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct RunBinding { pub grant: String, pub peer: String, pub until: i64 }
impl RunBinding {
    pub fn check_agent(&self, db: &Db, agent: &str) -> Result<CapabilityGrant> {
        let grant = self.current(db)?;
        let allowed = Call {
            capability: Capability::TaskStart,
            resource: Resource { kind: ResourceKind::Agent, id: agent.into() },
            arguments: Value::Null,
        };
        if !grant.permits(&allowed) { bail!("agent is no longer shared by this grant"); }
        Ok(grant)
    }
    pub fn current(&self, db: &Db) -> Result<CapabilityGrant> {
        if self.until <= crate::db::unix_now() { bail!("Gateway permission expired"); }
        let node=Node::open(&db.data_dir().join("gateway-node.sqlite")).map_err(|_|anyhow::anyhow!("Gateway permission unavailable"))?;
        let grant=node.capability_grant(&self.grant,&self.peer).map_err(|_|anyhow::anyhow!("Gateway permission revoked or expired"))?;
        Ok(grant)
    }
}

fn live(node:&Node, grant:&CapabilityGrant, call:&Call)->Result<CapabilityGrant>{
    let current=node.capability_grant(&grant.id,&grant.peer).map_err(|_|anyhow::anyhow!("Gateway permission revoked or expired"))?;
    if !current.permits(call){bail!("operation or resource is outside the current grant");}
    Ok(current)
}

/// The owner-authorized worker calls this for received messages; external
/// runs pass their local agent name as an additional permission cap.
pub async fn execute(
    db:&Db, vault:Option<&VaultKey>, guard:&Guard, runner:Option<&Arc<TaskRunner>>,
    node:&Node, grant:&CapabilityGrant, call:&Call, local_agent:Option<&str>,
)->Result<Value>{
    call.validate().map_err(|_|anyhow::anyhow!("invalid Gateway operation"))?;
    let grant=live(node,grant,call)?;
    if !db.ops_enabled()? {bail!("operations are switched off by the administrator");}
    let result=match call.capability {
        Capability::AgentStatus=>{
            ensure_fields(&call.arguments,&[])?;
            let runner=runner.ok_or_else(||anyhow::anyhow!("built-in agents unavailable"))?;
            let agent=runner.assistants().await?.into_iter().find(|a|a.name==call.resource.id)
                .ok_or_else(||anyhow::anyhow!("shared agent unavailable"))?;
            // A busy task title or terminal detail may name private work.
            let task_support = runner.gateway_task_support(&agent.name);
            json!({"name":agent.name,"display_name":agent.display_name,"kind":agent.kind,"model":agent.model,"state":agent.state,
                "gateway_tasks_supported":task_support.is_ok(),"gateway_task_requirement":task_support.err()})
        },
        Capability::TaskStart=>{
            ensure_fields(&call.arguments,&["message"])?;
            if local_agent.is_some(){bail!("a Gateway task cannot start another task");}
            let message=text(&call.arguments,"message",6000)?;
            let runner=runner.ok_or_else(||anyhow::anyhow!("built-in agents unavailable"))?;
            let run=runner.start_gateway_task(&grant,&call.resource.id,&message).await
                .map_err(|e|anyhow::anyhow!(e))?;
            json!({"run_id":run,"state":"started","agent":call.resource.id})
        },
        Capability::TaskRead=>{
            ensure_fields(&call.arguments,&["run_id"])?;
            let id=text(&call.arguments,"run_id",100)?;
            let run=db.run(&id)?.ok_or_else(||anyhow::anyhow!("task unavailable"))?;
            let scope:crate::runscope::RunScope=serde_json::from_str(&run.scope)?;
            let binding=scope.gateway.ok_or_else(||anyhow::anyhow!("task unavailable"))?;
            if binding.grant!=grant.id||binding.peer!=grant.peer||run.agent!=call.resource.id{bail!("task unavailable");}
            let answer=db.run_events(&id,TASK_ANSWER_SEQ-1,1)?.into_iter()
                .find(|e|e.seq==TASK_ANSWER_SEQ&&e.stream=="gateway_answer").map(|e|e.body);
            json!({"run_id":id,"agent":run.agent,"state":run.status,"answer":answer,"summary":run.summary})
        },
        _=>provider_call(db,vault,guard,node,&grant,call,local_agent).await?,
    };
    live(node,&grant,call)?;
    let guard=match vault {Some(key)=>guard.with_secrets(&ops::stored_secrets(db,key)?),None=>guard.clone()};
    let result=scrub_value(&result,&guard);
    if serde_json::to_vec(&result)?.len()>lore_gateway::protocol::capabilities::MAX_RESULT_BYTES{
        bail!("result exceeds the Gateway size limit; request a smaller item");
    }
    Ok(result)
}

fn scrub_value(value:&Value,guard:&Guard)->Value {match value{
    Value::String(s)=>Value::String(crate::leakscan::redact_formats(&guard.redact(s,""))),
    Value::Array(a)=>Value::Array(a.iter().map(|v|scrub_value(v,guard)).collect()),
    Value::Object(o)=>Value::Object(o.iter().map(|(k,v)|(guard.redact(k,""),scrub_value(v,guard))).collect()),
    _=>value.clone(),
}}
fn ensure_fields(args:&Value,allowed:&[&str])->Result<()>{
    if args.is_null(){return Ok(());}
    let map=args.as_object().ok_or_else(||anyhow::anyhow!("arguments must be an object"))?;
    if map.keys().any(|k|!allowed.contains(&k.as_str())){bail!("unsupported operation argument");}
    Ok(())
}
fn text(args:&Value,key:&str,max:usize)->Result<String>{
    let value=args.get(key).and_then(Value::as_str).ok_or_else(||anyhow::anyhow!("missing {key}"))?;
    if value.trim().is_empty()||value.len()>max||value.contains('\0'){bail!("invalid {key}");}
    Ok(value.to_string())
}
fn optional_text(args:&Value,key:&str,max:usize)->Result<Option<String>>{
    if args.get(key).is_none_or(Value::is_null){Ok(None)}else{text(args,key,max).map(Some)}
}
fn plain_id(args:&Value,key:&str)->Result<String>{
    let s=text(args,key,100)?;
    if !s.bytes().all(|b|b.is_ascii_alphanumeric()||matches!(b,b'-'|b'_')){bail!("invalid {key}");}
    Ok(s)
}
fn file_path(args:&Value)->Result<String>{
    let s=text(args,"path",500)?;
    if s.starts_with('/')||s.contains('%')||s.contains('\\')||s.contains('?')||s.contains('#')
        ||s.split('/').any(|p|p.is_empty()||p=="."||p=="..")
        ||!s.bytes().all(|b|b.is_ascii_alphanumeric()||matches!(b,b'-'|b'_'|b'.'|b'/')){
        bail!("path must be a plain relative repository path");
    }
    if crate::leakscan::name_rule(&s).is_some()||crate::runscope::ci_path(&s).is_some(){bail!("private files and CI definitions are outside Gateway file access");}
    Ok(s)
}
fn issue_number(args:&Value)->Result<u64>{args["number"].as_u64().filter(|n|*n>0).ok_or_else(||anyhow::anyhow!("number must be positive"))}

/// Build a fixed endpoint from a typed operation. The peer never supplies an
/// HTTP method, API base, arbitrary path, environment variable or SSH command.
fn request(call:&Call)->Result<(OpsRequest,&'static str)>{
    let args=&call.arguments;let id=&call.resource.id;
    let action=args.get("action").and_then(Value::as_str).unwrap_or("info");
    let provider=match call.resource.kind{
        ResourceKind::Github=>ops::GITHUB,ResourceKind::GithubOrg=>ops::GITHUB_ORG,
        ResourceKind::DokployApplication|ResourceKind::DokployCompose=>ops::DOKPLOY,
        ResourceKind::CloudflareZone=>ops::CLOUDFLARE,_=>bail!("not a provider resource"),
    };
    let mut req=OpsRequest{provider,method:"GET".into(),path:String::new(),query:None,body:None};
    let projection=match(call.capability,action){
        (Capability::GithubRead,"info")=>{ensure_fields(args,&["action"])?;req.path=format!("/repos/{id}");"repository"},
        (Capability::GithubRead,"issues"|"pulls")=>{ensure_fields(args,&["action"])?;req.path=format!("/repos/{id}/{action}");req.query=Some(serde_json::Map::from_iter([("per_page".into(),json!(10)),("state".into(),json!("open"))]));"issues"},
        (Capability::GithubRead,"file")=>{ensure_fields(args,&["action","path"])?;req.path=format!("/repos/{id}/contents/{}",file_path(args)?);"file"},
        (Capability::GithubWrite,"put_file")=>{
            ensure_fields(args,&["action","path","content","message","sha"])?;
            req.path=format!("/repos/{id}/contents/{}",file_path(args)?);req.method="PUT".into();
            let content=text(args,"content",6000)?;let message=text(args,"message",240)?;
            let mut body=json!({"message":message,"content":base64::engine::general_purpose::STANDARD.encode(content.as_bytes())});
            if let Some(sha)=optional_text(args,"sha",40)?{
                if sha.len()!=40||!sha.bytes().all(|b|b.is_ascii_hexdigit()){bail!("invalid existing-file sha");}body["sha"]=json!(sha);
            }
            req.body=Some(body);"file_write"
        },
        (Capability::GithubWrite,"create_issue")=>{
            ensure_fields(args,&["action","title","body"])?;req.path=format!("/repos/{id}/issues");req.method="POST".into();
            req.body=Some(json!({"title":text(args,"title",240)?,"body":text(args,"body",6000)?}));"issue"
        },
        (Capability::GithubWrite,"comment_issue")=>{
            ensure_fields(args,&["action","number","body"])?;req.path=format!("/repos/{id}/issues/{}/comments",issue_number(args)?);req.method="POST".into();
            req.body=Some(json!({"body":text(args,"body",6000)?}));"issue"
        },
        (Capability::DokployRead,"info")=>{
            ensure_fields(args,&["action"])?;let(service,key)=dokploy_kind(&call.resource)?;
            req.path=format!("/{service}.one");req.query=Some(serde_json::Map::from_iter([(key.into(),json!(id))]));"deployment"
        },
        (Capability::DokployDeploy,"deploy")=>{
            ensure_fields(args,&["action"])?;let(service,key)=dokploy_kind(&call.resource)?;
            req.path=format!("/{service}.deploy");req.method="POST".into();req.body=Some(json!({key:id}));"deployment_started"
        },
        (Capability::CloudflareRead,"info")=>{ensure_fields(args,&["action"])?;req.path=format!("/zones/{id}");"zone"},
        (Capability::CloudflareRead,"dns")=>{ensure_fields(args,&["action"])?;req.path=format!("/zones/{id}/dns_records");req.query=Some(serde_json::Map::from_iter([("per_page".into(),json!(20))]));"dns"},
        (Capability::CloudflareDnsWrite,"create"|"update"|"delete")=>{
            ensure_fields(args,&["action","record_id","type","name","content","ttl","proxied"])?;
            req.path=if action=="create"{format!("/zones/{id}/dns_records")}else{format!("/zones/{id}/dns_records/{}",plain_id(args,"record_id")?)};
            req.method=match action{"create"=>"POST","update"=>"PUT",_=>"DELETE"}.into();
            if action!="delete"{
                let kind=text(args,"type",10)?;
                if !["A","AAAA","CNAME","TXT","MX","NS","SRV","CAA"].contains(&kind.as_str()){bail!("unsupported DNS record type");}
                // Complex record types need typed provider data and are not
                // guessed from an unstructured value.
                if matches!(kind.as_str(),"MX"|"SRV"|"CAA"){bail!("this Gateway operation supports A, AAAA, CNAME, TXT and NS records");}
                let ttl=args.get("ttl").and_then(Value::as_u64).unwrap_or(1);
                if ttl!=1&&!(60..=86400).contains(&ttl){bail!("invalid DNS TTL");}
                let proxied=args.get("proxied").and_then(Value::as_bool).unwrap_or(false);
                req.body=Some(json!({"type":kind,"name":text(args,"name",253)?,"content":text(args,"content",4000)?,"ttl":ttl,"proxied":proxied}));
            }"dns_write"
        },
        _=>bail!("unsupported typed operation; see Gateway operation help"),
    };
    ops::validate(&req).map_err(|e|anyhow::anyhow!(e.message().to_owned()))?;
    Ok((req,projection))
}
fn dokploy_kind(resource:&Resource)->Result<(&'static str,&'static str)>{match resource.kind{
    ResourceKind::DokployApplication=>Ok(("application","applicationId")),
    ResourceKind::DokployCompose=>Ok(("compose","composeId")),_=>bail!("invalid deployment resource"),
}}
fn fields(value:&Value,keys:&[&str])->Value{let mut out=serde_json::Map::new();for key in keys{if let Some(v)=value.get(*key){out.insert((*key).into(),v.clone());}}Value::Object(out)}
fn project_result(value:&Value,projection:&str)->Result<Value>{Ok(match projection{
    "repository"=>fields(value,&["full_name","private","description","default_branch","html_url","open_issues_count"]),
    "issues"=>Value::Array(value.as_array().ok_or_else(||anyhow::anyhow!("provider response unavailable"))?.iter().take(10).map(|v|fields(v,&["number","title","body","state","html_url"])).collect()),
    "issue"=>fields(value,&["number","id","title","body","state","html_url"]),
    "file"=>{
        if value["type"].as_str()!=Some("file")||value["encoding"].as_str()!=Some("base64"){bail!("only a single text file can be read");}
        let raw=value["content"].as_str().ok_or_else(||anyhow::anyhow!("file content unavailable"))?.replace(['\n','\r'],"");
        if raw.len()>12000{bail!("file exceeds the Gateway read limit");}
        let decoded=base64::engine::general_purpose::STANDARD.decode(raw)?;
        let content=String::from_utf8(decoded).map_err(|_|anyhow::anyhow!("file is not UTF-8 text"))?;
        json!({"path":value["path"],"sha":value["sha"],"content":content})
    },
    "file_write"=>json!({"path":value["content"]["path"],"sha":value["content"]["sha"],"commit":value["commit"]["sha"]}),
    "deployment"=>fields(value,&["name","appName","applicationId","composeId","applicationStatus","composeStatus","createdAt"]),
    "deployment_started"=>json!({"accepted":true}),
    "zone"=>fields(&value["result"],&["id","name","status","paused"]),
    "dns"=>Value::Array(value["result"].as_array().ok_or_else(||anyhow::anyhow!("DNS response unavailable"))?.iter().take(20).map(|v|fields(v,&["id","type","name","content","ttl","proxied"])).collect()),
    "dns_write"=>json!({"success":value["success"],"record":fields(&value["result"],&["id","type","name","content","ttl","proxied"])}),
    _=>bail!("unknown response projection"),
})}

async fn provider_call(db:&Db,vault:Option<&VaultKey>,guard:&Guard,node:&Node,grant:&CapabilityGrant,call:&Call,local_agent:Option<&str>)->Result<Value>{
    let(req,projection)=request(call)?;
    let key=vault.ok_or_else(||anyhow::anyhow!("credential vault unavailable"))?;
    if let Some(agent)=local_agent{
        let level=ops::effective_level(db,agent,agent,req.provider.id)?;
        if level=="off"||(level!="full"&&req.method!="GET"){bail!("the selected agent has no permission for this provider operation");}
    }
    let stored=db.vault(req.provider.id)?.ok_or_else(||anyhow::anyhow!("provider credential unavailable"))?;
    if req.provider.needs_url&&stored.base_url.trim().is_empty(){bail!("provider address unavailable");}
    let secret=key.decrypt(req.provider.id,&stored.base_url,&stored.nonce,&stored.secret)?;
    let guard=guard.with_secrets(&ops::stored_secrets(db,key)?).with_vault_flags(&db.flagged_vault_versions()?);
    let http=ops::client();let base=req.provider.api_base(&stored.base_url);
    if req.provider.service()=="github"&&req.method!="GET"{
        crate::leakscan::check_rest(&crate::leakscan::RestCall{
            client:&http,api_base:&base,provider:&req.provider,secret:&secret,
            scanner:&crate::leakscan::Scanner::new(&guard),allow_public:false,
            method:&req.method,path:&req.path,body:req.body.as_ref(),
        }).await.map_err(|e|anyhow::anyhow!(e.message))?;
    }
    live(node,grant,call)?;
    let started=Instant::now();
    let answer=ops::call_with_limit(&http,&base,&secret,&guard,&req,24000).await;
    let status=answer.as_ref().map(|r|i64::from(r.status)).unwrap_or(0);
    let _=db.log_op(&format!("gateway-{}",grant.peer),None,req.provider.id,&req.method,&req.path,status,
        if(200..300).contains(&status){"ok"}else{"error"},"Gateway capability operation",started.elapsed().as_millis()as i64);
    let answer=answer.map_err(|_|anyhow::anyhow!("provider request failed"))?;
    if !(200..300).contains(&answer.status)||answer.truncated{bail!("provider request failed or result exceeded the response limit");}
    let value:Value=serde_json::from_str(&answer.body).unwrap_or(Value::Null);
    project_result(&value,projection)
}

#[cfg(test)]
mod tests{
    use super::*;
    fn call(capability:Capability,resource:&str,args:Value)->Call{Call{capability,resource:Resource::parse(resource).unwrap(),arguments:args}}
    #[test] fn typed_routes_cannot_choose_another_resource_or_secret_endpoint(){
        let c=call(Capability::GithubRead,"github:example/repository",json!({"action":"file","path":"../private"}));assert!(request(&c).is_err());
        let c=call(Capability::GithubRead,"github:example/repository",json!({"action":"file","path":".env"}));assert!(request(&c).is_err());
        let c=call(Capability::DokployRead,"dokploy_application:example",json!({"action":"info","path":"/settings.all"}));assert!(request(&c).is_err());
        let c=call(Capability::GithubWrite,"github:example/repository",json!({"action":"put_file","path":".github/workflows/run.yml","content":"test","message":"test"}));assert!(request(&c).is_err());
    }
    #[test] fn deployment_projection_never_returns_environment_or_credentials(){
        let v=project_result(&json!({"name":"Example","applicationStatus":"running","env":"private","password":"private","githubId":"private"}),"deployment").unwrap();
        assert_eq!(v,json!({"name":"Example","applicationStatus":"running"}));
    }
    #[test] fn deployment_operation_carries_only_the_selected_service(){
        let c=call(Capability::DokployDeploy,"dokploy_application:example",json!({"action":"deploy"}));let(r,_)=request(&c).unwrap();
        assert_eq!(r.path,"/application.deploy");assert_eq!(r.body,Some(json!({"applicationId":"example"})));
    }
}
