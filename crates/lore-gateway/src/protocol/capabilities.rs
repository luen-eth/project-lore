//! Versioned, typed Gateway capabilities. These messages are opaque to the
//! relay; an older node rejects them instead of interpreting them as a
//! legacy text-export grant. No capability represents secrets, SSH or mail.
use crate::Result;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::BTreeSet;

pub const MAX_RESOURCES: usize = 32;
pub const MAX_ARGUMENT_BYTES: usize = 8192;
pub const MAX_RESULT_BYTES: usize = 16384;

#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "snake_case")]
pub enum Capability {
    AgentStatus,
    GithubRead,
    DokployRead,
    CloudflareRead,
    TaskStart,
    TaskRead,
    GithubWrite,
    DokployDeploy,
    CloudflareDnsWrite,
}

impl Capability {
    pub const ALL: [Self; 9] = [Self::AgentStatus, Self::GithubRead, Self::DokployRead,
        Self::CloudflareRead, Self::TaskStart, Self::TaskRead, Self::GithubWrite,
        Self::DokployDeploy, Self::CloudflareDnsWrite];
    pub fn key(self) -> &'static str { match self {
        Self::AgentStatus => "agent_status", Self::GithubRead => "github_read",
        Self::DokployRead => "dokploy_read", Self::CloudflareRead => "cloudflare_read",
        Self::TaskStart => "task_start", Self::TaskRead => "task_read",
        Self::GithubWrite => "github_write", Self::DokployDeploy => "dokploy_deploy",
        Self::CloudflareDnsWrite => "cloudflare_dns_write",
    }}
    pub fn label(self) -> &'static str { match self {
        Self::AgentStatus => "Agent status", Self::GithubRead => "Read selected GitHub repositories",
        Self::DokployRead => "Read selected Dokploy services", Self::CloudflareRead => "Read selected DNS zones",
        Self::TaskStart => "Start an isolated agent task", Self::TaskRead => "Read this grant's task results",
        Self::GithubWrite => "Write selected GitHub repositories", Self::DokployDeploy => "Deploy selected Dokploy services",
        Self::CloudflareDnsWrite => "Change DNS in selected zones",
    }}
    pub fn parse(s: &str) -> Result<Self> {
        Self::ALL.into_iter().find(|c| c.key() == s).ok_or("unknown capability".into())
    }
    pub fn writes(self) -> bool { matches!(self, Self::TaskStart | Self::GithubWrite | Self::DokployDeploy | Self::CloudflareDnsWrite) }
    pub fn accepts(self, resource: &Resource) -> bool { match self {
        Self::AgentStatus | Self::TaskStart | Self::TaskRead => resource.kind == ResourceKind::Agent,
        Self::GithubRead | Self::GithubWrite => matches!(resource.kind, ResourceKind::Github | ResourceKind::GithubOrg),
        Self::DokployRead | Self::DokployDeploy => matches!(resource.kind, ResourceKind::DokployApplication | ResourceKind::DokployCompose),
        Self::CloudflareRead | Self::CloudflareDnsWrite => resource.kind == ResourceKind::CloudflareZone,
    }}
}

#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Package { AgentStatusV1, IntegrationReadV1, TaskV1, FullAccessV1 }
impl Package {
    pub fn key(self) -> &'static str { match self {
        Self::AgentStatusV1 => "agent_status_v1", Self::IntegrationReadV1 => "integration_read_v1",
        Self::TaskV1 => "task_v1", Self::FullAccessV1 => "full_access_v1",
    }}
    pub fn label(self) -> &'static str { match self {
        Self::AgentStatusV1 => "Agent Status", Self::IntegrationReadV1 => "Integration Read",
        Self::TaskV1 => "Task", Self::FullAccessV1 => "Full Access",
    }}
    pub fn capabilities(self) -> &'static [Capability] { use Capability::*; match self {
        Self::AgentStatusV1 => &[AgentStatus],
        Self::IntegrationReadV1 => &[AgentStatus, GithubRead, DokployRead, CloudflareRead],
        Self::TaskV1 => &[AgentStatus, GithubRead, DokployRead, CloudflareRead, TaskStart, TaskRead],
        Self::FullAccessV1 => &Capability::ALL,
    }}
    pub fn parse(s: &str) -> Result<Self> {
        [Self::AgentStatusV1, Self::IntegrationReadV1, Self::TaskV1, Self::FullAccessV1]
            .into_iter().find(|p| p.key() == s).ok_or("unknown permission package".into())
    }
}

#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "snake_case")]
pub enum ResourceKind { Agent, Github, GithubOrg, DokployApplication, DokployCompose, CloudflareZone }
impl ResourceKind {
    pub fn key(self) -> &'static str { match self {
        Self::Agent => "agent", Self::Github => "github", Self::GithubOrg => "github_org",
        Self::DokployApplication => "dokploy_application", Self::DokployCompose => "dokploy_compose",
        Self::CloudflareZone => "cloudflare_zone",
    }}
    pub fn parse(s: &str) -> Result<Self> {
        [Self::Agent, Self::Github, Self::GithubOrg, Self::DokployApplication, Self::DokployCompose, Self::CloudflareZone]
            .into_iter().find(|r| r.key() == s).ok_or("unknown resource kind".into())
    }
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq, PartialOrd, Ord)]
#[serde(deny_unknown_fields)]
pub struct Resource { pub kind: ResourceKind, pub id: String }
impl Resource {
    pub fn validate(&self) -> Result<()> {
        let plain = |s: &str| !s.is_empty() && s.len() <= 100
            && s.bytes().all(|c| c.is_ascii_alphanumeric() || matches!(c, b'-' | b'_' | b'.'))
            && s != "." && s != "..";
        let valid = match self.kind {
            ResourceKind::Github | ResourceKind::GithubOrg => self.id.split_once('/')
                .is_some_and(|(o, r)| plain(o) && plain(r) && !r.ends_with(".git")),
            _ => plain(&self.id),
        };
        if valid { Ok(()) } else { Err("invalid resource id".into()) }
    }
    pub fn key(&self) -> String { format!("{}:{}", self.kind.key(), self.id) }
    pub fn parse(s: &str) -> Result<Self> {
        let (kind, id) = s.split_once(':').ok_or("resource must be kind:id")?;
        let resource = Self { kind: ResourceKind::parse(kind)?, id: id.to_string() };
        resource.validate()?;
        Ok(resource)
    }
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Call {
    pub capability: Capability,
    pub resource: Resource,
    #[serde(default)]
    pub arguments: Value,
}
impl Call {
    pub fn validate(&self) -> Result<()> {
        self.resource.validate()?;
        if !self.capability.accepts(&self.resource)
            || (!self.arguments.is_null() && !self.arguments.is_object())
            || serde_json::to_vec(&self.arguments)?.len() > MAX_ARGUMENT_BYTES {
            return Err("invalid capability call".into());
        }
        Ok(())
    }
}

pub fn valid_capabilities(caps: &[Capability], package: Option<Package>) -> bool {
    !caps.is_empty() && caps.len() <= Capability::ALL.len()
        && caps.iter().collect::<BTreeSet<_>>().len() == caps.len()
        && package.is_none_or(|p| p.capabilities().len() == caps.len()
            && p.capabilities().iter().all(|c| caps.contains(c)))
}
pub fn valid_resources(resources: &[Resource]) -> bool {
    !resources.is_empty() && resources.len() <= MAX_RESOURCES
        && resources.iter().collect::<BTreeSet<_>>().len() == resources.len()
        && resources.iter().all(|r| r.validate().is_ok())
}
