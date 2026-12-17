//! Local consent and invocation state. Grants are checked on receipt, when
//! work is taken, on every task tool call, and again before a result leaves.
use super::*;
use crate::protocol::capabilities::*;
use serde_json::Value;

pub(super) const SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS capability_notices (
 id TEXT PRIMARY KEY, peer TEXT NOT NULL, alias TEXT NOT NULL, inbound INTEGER NOT NULL,
 package TEXT NOT NULL, capabilities TEXT NOT NULL, resources TEXT NOT NULL DEFAULT '[]',
 hours INTEGER NOT NULL, state TEXT NOT NULL, until INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS capability_resources (id TEXT PRIMARY KEY, body TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS capability_calls (
 id TEXT PRIMARY KEY, grant_id TEXT NOT NULL, peer TEXT NOT NULL, body TEXT NOT NULL,
 status TEXT NOT NULL, result TEXT NOT NULL DEFAULT 'null', until INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS capability_incoming (
 id TEXT PRIMARY KEY, grant_id TEXT NOT NULL, peer TEXT NOT NULL, body TEXT NOT NULL,
 status TEXT NOT NULL, until INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS capability_outbox (id TEXT PRIMARY KEY, grant_id TEXT NOT NULL);
";

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct CapabilityNotice {
    pub id: String, pub peer: String, pub alias: String, pub inbound: bool,
    pub package: Option<Package>, pub capabilities: Vec<Capability>,
    pub resources: Vec<Resource>, pub hours: u8, pub state: String, pub until: i64,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct CapabilityGrant {
    pub id: String, pub peer: String, pub capabilities: Vec<Capability>,
    pub resources: Vec<Resource>, pub until: i64,
}
impl CapabilityGrant {
    pub fn permits(&self, call: &Call) -> bool {
        self.until > now() && call.validate().is_ok()
            && self.capabilities.contains(&call.capability) && self.resources.contains(&call.resource)
    }
}
#[derive(Clone, Debug, Serialize)]
pub struct IncomingCapabilityCall { pub id: String, pub grant: CapabilityGrant, pub call: Call }
#[derive(Clone, Debug, Serialize)]
pub struct CapabilityOperation {
    pub id: String, pub grant_id: String, pub peer: String, pub call: Call,
    pub status: String, pub result: Value,
}

fn notice(db: &Connection, id: &str) -> Result<Option<CapabilityNotice>> {
    db.query_row("SELECT id,peer,alias,inbound,package,capabilities,resources,hours,state,until FROM capability_notices WHERE id=?1", [id], |r| {
        Ok((r.get::<_,String>(0)?,r.get::<_,String>(1)?,r.get::<_,String>(2)?,r.get::<_,bool>(3)?,
            r.get::<_,String>(4)?,r.get::<_,String>(5)?,r.get::<_,String>(6)?,r.get::<_,u8>(7)?,r.get::<_,String>(8)?,r.get::<_,i64>(9)?))
    }).optional()?.map(|(id,peer,alias,inbound,package,caps,resources,hours,state,until)| Ok(CapabilityNotice {
        id,peer,alias,inbound,package:serde_json::from_str(&package)?,capabilities:serde_json::from_str(&caps)?,
        resources:serde_json::from_str(&resources)?,hours,state,until,
    })).transpose()
}
fn insert(db: &Connection, n: &CapabilityNotice) -> Result<()> {
    db.execute("INSERT INTO capability_notices VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10)",
        params![n.id,n.peer,n.alias,n.inbound,serde_json::to_string(&n.package)?,serde_json::to_string(&n.capabilities)?,
            serde_json::to_string(&n.resources)?,n.hours,n.state,n.until])?;
    Ok(())
}
fn active(db: &Connection, id: &str, peer: &str, inbound: bool) -> Result<CapabilityGrant> {
    let n = notice(db,id)?.ok_or("permission is unavailable")?;
    if n.peer != peer || n.inbound != inbound || n.state != "approved" || n.until <= now() {
        return Err("permission is no longer active".into());
    }
    let mut resources=n.resources;
    if inbound {
        resources.retain(|r| db.query_row("SELECT 1 FROM capability_resources WHERE id=?1",[r.key()], |_| Ok(())).optional().ok().flatten().is_some());
    }
    Ok(CapabilityGrant{id:n.id,peer:n.peer,capabilities:n.capabilities,resources,until:n.until})
}
fn queue(db: &Connection, packet: &Envelope, grant: Option<&str>) -> Result<()> {
    super::state::queue(db,packet)?;
    if let Some(grant)=grant {
        db.execute("INSERT INTO capability_outbox VALUES(?1,?2)",params![packet.id,grant])?;
    }
    Ok(())
}
pub(super) fn cleanup(db: &Connection) -> Result<()> {
    db.execute("DELETE FROM outbox WHERE id IN (SELECT id FROM capability_outbox WHERE NOT EXISTS
        (SELECT 1 FROM capability_notices n WHERE n.id=grant_id AND n.state='approved' AND n.until>?1))",[now()])?;
    db.execute("DELETE FROM capability_outbox WHERE NOT EXISTS (SELECT 1 FROM outbox WHERE outbox.id=capability_outbox.id)",[])?;
    db.execute("UPDATE capability_incoming SET status='expired' WHERE status IN ('pending','running') AND until<=?1",[now()])?;
    db.execute("UPDATE capability_calls SET status='expired',result='null' WHERE until<=?1",[now()])?;
    db.execute("DELETE FROM capability_incoming WHERE until<?1",[now()-7*REQUEST_SECONDS])?;
    db.execute("DELETE FROM capability_calls WHERE until<?1",[now()-7*REQUEST_SECONDS])?;
    db.execute("DELETE FROM capability_notices WHERE until<?1",[now()-7*REQUEST_SECONDS])?;
    Ok(())
}
pub(super) fn may_send(db: &Connection, packet: &str) -> Result<bool> {
    let grant:Option<String>=db.query_row("SELECT grant_id FROM capability_outbox WHERE id=?1",[packet],|r|r.get(0)).optional()?;
    Ok(match grant { None=>true,Some(id)=>notice(db,&id)?.is_some_and(|n|n.state=="approved"&&n.until>now()) })
}

impl Node {
    pub fn capability_resources(&self) -> Result<Vec<Resource>> {
        let db=self.db()?;
        let mut q=db.prepare("SELECT body FROM capability_resources ORDER BY id")?;
        q.query_map([],|r|r.get::<_,String>(0))?.collect::<rusqlite::Result<Vec<_>>>()?.into_iter().map(|s|Ok(serde_json::from_str(&s)?)).collect()
    }
    pub fn add_capability_resource(&self, resource: &Resource) -> Result<()> {
        resource.validate()?;
        let db=self.db()?;
        let count:i64=db.query_row("SELECT count(*) FROM capability_resources",[],|r|r.get(0))?;
        if count>=256 { return Err("shared resource list is full".into()); }
        db.execute("INSERT OR REPLACE INTO capability_resources VALUES(?1,?2)",params![resource.key(),serde_json::to_string(resource)?])?;
        Ok(())
    }
    pub fn remove_capability_resource(&self, key: &str) -> Result<()> {
        let mut db=self.db()?;let tx=db.transaction()?;
        tx.execute("DELETE FROM capability_resources WHERE id=?1",[key])?;
        let ids={let mut q=tx.prepare("SELECT id FROM capability_notices WHERE inbound=1 AND state='approved'")?;
            q.query_map([],|r|r.get::<_,String>(0))?.collect::<rusqlite::Result<Vec<_>>>()?};
        for id in ids {
            let Some(n)=notice(&tx,&id)? else {continue};
            if !n.resources.iter().any(|r|r.key()==key){continue;}
            // Removing a resource revokes affected grants atomically. Re-adding
            // it later never restores an old permission or a queued result.
            tx.execute("UPDATE capability_notices SET state='revoked',until=?1 WHERE id=?2",params![now(),id])?;
            tx.execute("UPDATE capability_incoming SET status='revoked' WHERE grant_id=?1 AND status IN ('pending','running')",[&id])?;
            if let Ok(config)=read_config(&tx) && let Ok(member)=config.member()
                &&let Ok(identity)=Identity::from_seed(&member.seed)
                &&let Ok(packet)=identity.seal(&n.peer,&Message::CapabilityRevoke{request:id}) {
                let _=queue(&tx,&packet,None);
            }
        }
        cleanup(&tx)?;tx.commit()?;Ok(())
    }
    pub fn request_capabilities(&self, peer: &Peer, package: Option<Package>, capabilities: &[Capability], hours: u8) -> Result<()> {
        if !valid_alias(&peer.alias)||!valid_capabilities(capabilities,package)||!(1..=8).contains(&hours){return Err("invalid capability request".into());}
        let mut db=self.db()?; let tx=db.transaction()?; cleanup(&tx)?;
        let pending:i64=tx.query_row("SELECT count(*) FROM capability_notices WHERE inbound=0 AND state='pending' AND until>?1",[now()],|r|r.get(0))?;
        if pending>=16 {return Err("too many pending capability requests".into());}
        let config=read_config(&tx)?; let identity=Identity::from_seed(&config.member()?.seed)?;
        let until=now()+REQUEST_SECONDS;
        let packet=identity.seal(&peer.id,&Message::CapabilityRequest{alias:config.alias,package,capabilities:capabilities.to_vec(),hours,until})?;
        insert(&tx,&CapabilityNotice{id:packet.id.clone(),peer:peer.id.clone(),alias:peer.alias.clone(),inbound:false,package,
            capabilities:capabilities.to_vec(),resources:vec![],hours,state:"pending".into(),until})?;
        queue(&tx,&packet,None)?; tx.commit()?; Ok(())
    }
    pub fn decide_capabilities(&self,id:&str,capabilities:&[Capability],resources:&[Resource],minutes:u16,fingerprint:&str)->Result<()> {
        let mut db=self.db()?; let tx=db.transaction()?;
        let n=notice(&tx,id)?.ok_or("request not found")?;
        if !n.inbound||n.state!="pending"||n.until<=now(){return Err("request is no longer pending".into());}
        let allowed=minutes>0;
        if allowed {
            if minutes>u16::from(n.hours)*60 || fingerprint.trim()!=n.peer || !valid_capabilities(capabilities,None)
                || !valid_resources(resources) || !capabilities.iter().all(|c| n.capabilities.contains(c))
                || !capabilities.iter().all(|c|resources.iter().any(|r|c.accepts(r))) {return Err("check fingerprint, narrowed operations, resources and duration".into());}
            for r in resources {
                if tx.query_row("SELECT 1 FROM capability_resources WHERE id=?1",[r.key()],|_|Ok(())).optional()?.is_none(){return Err("resource is not shared locally".into());}
            }
        }
        let caps=if allowed {capabilities.to_vec()} else {vec![]};
        let resources=if allowed {resources.to_vec()} else {vec![]};
        let until=now()+i64::from(minutes)*60;
        let config=read_config(&tx)?;let identity=Identity::from_seed(&config.member()?.seed)?;
        let packet=identity.seal(&n.peer,&Message::CapabilityDecision{request:n.id.clone(),capabilities:caps.clone(),resources:resources.clone(),until})?;
        tx.execute("UPDATE capability_notices SET state=?1,capabilities=?2,resources=?3,until=?4 WHERE id=?5",
            params![if allowed {"approved"}else{"denied"},serde_json::to_string(&caps)?,serde_json::to_string(&resources)?,until,id])?;
        queue(&tx,&packet,allowed.then_some(id))?;tx.commit()?;Ok(())
    }
    pub fn revoke_capabilities(&self,id:&str)->Result<()> {
        let mut db=self.db()?;let tx=db.transaction()?;
        let n=notice(&tx,id)?.ok_or("permission not found")?;
        if !n.inbound||n.state!="approved"{return Err("no active capability grant".into());}
        tx.execute("UPDATE capability_notices SET state='revoked',until=?1 WHERE id=?2",params![now(),id])?;
        tx.execute("UPDATE capability_incoming SET status='revoked' WHERE grant_id=?1 AND status IN ('pending','running')",[id])?;
        let config=read_config(&tx)?;let identity=Identity::from_seed(&config.member()?.seed)?;
        let packet=identity.seal(&n.peer,&Message::CapabilityRevoke{request:id.into()})?;
        let _=queue(&tx,&packet,None);cleanup(&tx)?;tx.commit()?;Ok(())
    }
    pub fn capability_notices(&self)->Result<Vec<CapabilityNotice>> {
        let db=self.db()?;cleanup(&db)?;
        let mut q=db.prepare("SELECT id FROM capability_notices ORDER BY rowid DESC LIMIT 128")?;
        let ids=q.query_map([],|r|r.get::<_,String>(0))?.collect::<rusqlite::Result<Vec<_>>>()?;
        ids.into_iter().map(|id|{let mut n=notice(&db,&id)?.ok_or("missing notice")?;
            if n.until<=now()&&matches!(n.state.as_str(),"approved"|"pending"){n.state="expired".into();}Ok(n)}).collect()
    }
    pub fn capability_grant(&self,id:&str,peer:&str)->Result<CapabilityGrant>{active(&*self.db()?,id,peer,true)}
    pub fn invoke_capability(&self,id:&str,call:&Call)->Result<String>{
        call.validate()?;let mut db=self.db()?;let tx=db.transaction()?;cleanup(&tx)?;
        let n=notice(&tx,id)?.ok_or("grant not found")?;let grant=active(&tx,id,&n.peer,false)?;
        if !grant.permits(call){return Err("operation or resource is outside the grant".into());}
        let count:i64=tx.query_row("SELECT count(*) FROM capability_calls WHERE status='pending'",[],|r|r.get(0))?;
        if count>=16{return Err("too many pending operations".into());}
        let config=read_config(&tx)?;let identity=Identity::from_seed(&config.member()?.seed)?;
        let packet=identity.seal(&n.peer,&Message::CapabilityInvoke{grant:id.into(),call:call.clone()})?;
        tx.execute("INSERT INTO capability_calls(id,grant_id,peer,body,status,until)VALUES(?1,?2,?3,?4,'pending',?5)",
            params![packet.id,id,n.peer,serde_json::to_string(call)?,grant.until.min(packet.expires_at)])?;
        queue(&tx,&packet,Some(id))?;tx.commit()?;Ok(packet.id)
    }
    pub fn capability_operations(&self)->Result<Vec<CapabilityOperation>>{
        let db=self.db()?;cleanup(&db)?;
        let mut q=db.prepare("SELECT c.id,c.grant_id,c.peer,c.body,c.status,c.result FROM capability_calls c JOIN capability_notices n ON n.id=c.grant_id WHERE n.state='approved' AND n.until>?1 ORDER BY c.rowid DESC LIMIT 40")?;
        let rows=q.query_map([now()],|r|Ok((r.get::<_,String>(0)?,r.get::<_,String>(1)?,r.get::<_,String>(2)?,r.get::<_,String>(3)?,r.get::<_,String>(4)?,r.get::<_,String>(5)?)))?.collect::<rusqlite::Result<Vec<_>>>()?;
        rows.into_iter().map(|(id,grant_id,peer,body,status,result)|Ok(CapabilityOperation{id,grant_id,peer,call:serde_json::from_str(&body)?,status,result:serde_json::from_str(&result)?})).collect()
    }
    /// At-most-once dispatch. Interrupted writes are marked running and are
    /// never replayed automatically after a crash or a network retry.
    pub fn take_capability_calls(&self)->Result<Vec<IncomingCapabilityCall>>{
        let mut db=self.db()?;let tx=db.transaction()?;cleanup(&tx)?;
        let rows={let mut q=tx.prepare("SELECT id,grant_id,peer,body FROM capability_incoming WHERE status='pending' AND until>?1 ORDER BY rowid LIMIT 4")?;
            q.query_map([now()],|r|Ok((r.get::<_,String>(0)?,r.get::<_,String>(1)?,r.get::<_,String>(2)?,r.get::<_,String>(3)?)))?.collect::<rusqlite::Result<Vec<_>>>()?};
        let mut found=vec![];
        for(id,g,p,body)in rows{let call:Call=serde_json::from_str(&body)?;
            match active(&tx,&g,&p,true){Ok(grant)if grant.permits(&call)=>{
                tx.execute("UPDATE capability_incoming SET status='running' WHERE id=?1 AND status='pending'",[&id])?;
                found.push(IncomingCapabilityCall{id,grant,call});},_=>{tx.execute("UPDATE capability_incoming SET status='denied' WHERE id=?1",[id])?;}}
        }
        tx.commit()?;Ok(found)
    }
    pub fn finish_capability_call(&self,id:&str,status:&str,result:Value)->Result<()> {
        if !matches!(status,"complete"|"denied"|"failed") || serde_json::to_vec(&result)?.len()>MAX_RESULT_BYTES{return Err("invalid result".into());}
        let mut db=self.db()?;let tx=db.transaction()?;
        let row:Option<(String,String,String)>=tx.query_row("SELECT grant_id,peer,body FROM capability_incoming WHERE id=?1 AND status='running' AND until>?2",params![id,now()],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?))).optional()?;
        if let Some((g,p,body))=row {
            let call:Call=serde_json::from_str(&body)?;
            if let Ok(grant)=active(&tx,&g,&p,true) && grant.permits(&call) {
                let config=read_config(&tx)?;let identity=Identity::from_seed(&config.member()?.seed)?;
                let packet=identity.seal(&p,&Message::CapabilityResult{call:id.into(),status:status.into(),result})?;
                queue(&tx,&packet,Some(&g))?;
            }
            tx.execute("UPDATE capability_incoming SET status=?1 WHERE id=?2",params![status,id])?;
        }
        tx.commit()?;Ok(())
    }
}

pub(super) fn handle(db:&Connection,identity:&Identity,packet:&Envelope,message:Message)->Result<()> {
    match message {
        Message::CapabilityRequest{alias,package,capabilities,hours,until}=>{
            if !valid_alias(&alias)||!valid_capabilities(&capabilities,package)||!(1..=8).contains(&hours)||until<=now()||until>now()+REQUEST_SECONDS+60{return Ok(());}
            let count:i64=db.query_row("SELECT count(*) FROM capability_notices WHERE inbound=1 AND state='pending' AND until>?1",[now()],|r|r.get(0))?;
            let same:i64=db.query_row("SELECT count(*) FROM capability_notices WHERE inbound=1 AND peer=?1 AND until>?2",params![packet.from,now()-REQUEST_SECONDS],|r|r.get(0))?;
            if count<128&&same<30&&notice(db,&packet.id)?.is_none(){insert(db,&CapabilityNotice{id:packet.id.clone(),peer:packet.from.clone(),alias,inbound:true,package,capabilities,resources:vec![],hours,state:"pending".into(),until})?;}
        },
        Message::CapabilityDecision{request,capabilities,resources,until}=>{
            if let Some(n)=notice(db,&request)? && !n.inbound && n.peer==packet.from && n.state=="pending"&&n.until>now(){
                if capabilities.is_empty(){db.execute("UPDATE capability_notices SET state='denied',until=?1 WHERE id=?2",params![now(),request])?;}
                else if valid_capabilities(&capabilities,None)&&valid_resources(&resources)&&capabilities.iter().all(|c|n.capabilities.contains(c))
                    &&capabilities.iter().all(|c|resources.iter().any(|r|c.accepts(r)))&&until>now()&&until<=now()+i64::from(n.hours)*3600+60{
                    db.execute("UPDATE capability_notices SET state='approved',capabilities=?1,resources=?2,until=?3 WHERE id=?4",params![serde_json::to_string(&capabilities)?,serde_json::to_string(&resources)?,until,request])?;
                }
            }
        },
        Message::CapabilityRevoke{request}=>{
            db.execute("UPDATE capability_notices SET state='revoked',until=?1 WHERE id=?2 AND peer=?3 AND inbound=0",params![now(),request,packet.from])?;
            db.execute("UPDATE capability_calls SET status='revoked',result='null' WHERE grant_id=?1 AND peer=?2",params![request,packet.from])?;
            cleanup(db)?;
        },
        Message::CapabilityInvoke{grant,call}=>{
            let permission=active(db,&grant,&packet.from,true);
            let count:i64=db.query_row("SELECT count(*) FROM capability_incoming WHERE status IN ('pending','running') AND until>?1",[now()],|r|r.get(0))?;
            let rate:i64=db.query_row("SELECT count(*) FROM capability_incoming WHERE peer=?1 AND until>?2",params![packet.from,now()-3600],|r|r.get(0))?;
            if let Ok(g)=permission && g.permits(&call)&&count<16&&rate<120{
                db.execute("INSERT OR IGNORE INTO capability_incoming VALUES(?1,?2,?3,?4,'pending',?5)",params![packet.id,grant,packet.from,serde_json::to_string(&call)?,g.until.min(packet.expires_at)])?;
            }else{
                let response=identity.seal(&packet.from,&Message::CapabilityResult{call:packet.id.clone(),status:"denied".into(),result:Value::Null})?;
                let _=queue(db,&response,None);
            }
        },
        Message::CapabilityResult{call,status,result}=>{
            if matches!(status.as_str(),"complete"|"failed"|"denied")&&serde_json::to_vec(&result)?.len()<=MAX_RESULT_BYTES{
                db.execute("UPDATE capability_calls SET status=?1,result=?2 WHERE id=?3 AND peer=?4 AND until>?5 AND status='pending'
                    AND EXISTS(SELECT 1 FROM capability_notices n WHERE n.id=capability_calls.grant_id AND n.state='approved' AND n.until>?5)",
                    params![status,serde_json::to_string(&result)?,call,packet.from,now()])?;
            }
        },
        _=>{},
    }Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::Path;
    fn node(path:&Path,alias:&str)->(Node,Identity,Peer){
        let node=Node::open(path).unwrap();let seed=random::<32>().unwrap();let key=Identity::from_seed(&seed).unwrap();
        write_config(&node.db().unwrap(),&Config{alias:alias.into(),member:Some(Membership{seed,token:random::<32>().unwrap()}),..Config::default()}).unwrap();
        let peer=Peer{id:key.id(),alias:alias.into(),memories:0,projects:0};(node,key,peer)
    }
    fn deliver(sender:&Node,target:&Node,key:&Identity){for packet in sender.outbox().unwrap(){
        target.receive(key,&packet).unwrap();target.receive(key,&packet).unwrap();
        sender.db().unwrap().execute("DELETE FROM outbox WHERE id=?1",[packet.id]).unwrap();
    }}
    #[test] fn consent_narrows_resources_and_replay_dispatches_once(){
        let dir=tempfile::tempdir().unwrap();let(a,ak,ap)=node(&dir.path().join("a.db"),"North Lore");let(b,bk,bp)=node(&dir.path().join("b.db"),"South Lore");
        let resource=Resource::parse("agent:claude-builtin").unwrap();b.add_capability_resource(&resource).unwrap();
        a.request_capabilities(&bp,Some(Package::TaskV1),Package::TaskV1.capabilities(),2).unwrap();deliver(&a,&b,&bk);
        let id=b.capability_notices().unwrap()[0].id.clone();
        assert!(b.decide_capabilities(&id,&[Capability::AgentStatus],&[resource.clone()],121,&ap.id).is_err());
        assert!(b.decide_capabilities(&id,&[Capability::GithubWrite],&[resource.clone()],60,&ap.id).is_err());
        assert!(b.decide_capabilities(&id,&[Capability::AgentStatus],&[resource.clone()],60,"unverified").is_err());
        b.decide_capabilities(&id,&[Capability::AgentStatus],&[resource.clone()],15,&ap.id).unwrap();deliver(&b,&a,&ak);
        let call=Call{capability:Capability::AgentStatus,resource:resource.clone(),arguments:Value::Null};
        assert!(a.invoke_capability(&id,&Call{capability:Capability::TaskStart,..call.clone()}).is_err());
        a.invoke_capability(&id,&call).unwrap();deliver(&a,&b,&bk);
        let pending=b.take_capability_calls().unwrap();assert_eq!(pending.len(),1);assert!(b.take_capability_calls().unwrap().is_empty());
        b.finish_capability_call(&pending[0].id,"complete",serde_json::json!({"state":"idle"})).unwrap();deliver(&b,&a,&ak);
        assert_eq!(a.capability_operations().unwrap()[0].status,"complete");
        a.invoke_capability(&id,&call).unwrap();deliver(&a,&b,&bk);let pending=b.take_capability_calls().unwrap();
        b.finish_capability_call(&pending[0].id,"complete",serde_json::json!({"state":"idle"})).unwrap();
        b.remove_capability_resource(&resource.key()).unwrap();b.add_capability_resource(&resource).unwrap();
        assert!(b.capability_grant(&id,&ap.id).is_err());deliver(&b,&a,&ak);
        assert!(a.capability_operations().unwrap().is_empty());assert!(a.invoke_capability(&id,&call).is_err());
    }
    #[test] fn unrelated_peer_and_expired_grant_are_denied(){
        let dir=tempfile::tempdir().unwrap();let(a,ak,ap)=node(&dir.path().join("a.db"),"North Lore");let(b,bk,bp)=node(&dir.path().join("b.db"),"South Lore");
        let resource=Resource::parse("github:example/repository").unwrap();b.add_capability_resource(&resource).unwrap();
        a.request_capabilities(&bp,None,&[Capability::GithubRead],1).unwrap();deliver(&a,&b,&bk);let id=b.capability_notices().unwrap()[0].id.clone();
        b.decide_capabilities(&id,&[Capability::GithubRead],&[resource],60,&ap.id).unwrap();deliver(&b,&a,&ak);
        assert!(b.capability_grant(&id,&bp.id).is_err());
        b.db().unwrap().execute("UPDATE capability_notices SET until=?1 WHERE id=?2",params![now()-1,id]).unwrap();
        assert!(b.capability_grant(&id,&ap.id).is_err());
    }
}
