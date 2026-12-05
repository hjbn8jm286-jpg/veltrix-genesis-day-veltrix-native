//! Recursive Sovereign Federation domain registry (RSFA slice).
//!
//! This is the policy core for a federation domain. It does not treat an
//! authenticated name as permission to create a domain, and a parent owner
//! does not receive the child domain's private payload.

extern crate alloc;

use alloc::collections::{BTreeMap, BTreeSet};
use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec::Vec;

use base64ct::{Base64, Encoding};

use crate::sha256_hex;

pub const MAX_DEPTH: u32 = 8;
pub const MAX_CHILDREN: u32 = 32;
pub const MAX_DOMAINS: usize = 64;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Visibility {
    Public,
    Restricted,
    Private,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Lifecycle {
    Temporary,
    Persistent,
    TaskBound,
    SessionBound,
    ContractBound,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DomainStatus {
    Active,
    Suspended,
    Dissolved,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DomainError {
    Denied,
    NotFound,
    ParentBoundary,
    Cycle,
    Depth,
    Quota,
    Budget,
    Conflict,
    Inconsistent,
    BadRecord,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DomainView {
    pub id: String,
    pub name: String,
    pub parent: Option<String>,
    pub visibility: Visibility,
    pub lifecycle: Lifecycle,
    pub status: DomainStatus,
}

#[derive(Clone)]
struct Domain {
    id: String,
    name: String,
    parent: Option<String>,
    creator: String,
    owner: String,
    visibility: Visibility,
    lifecycle: Lifecycle,
    status: DomainStatus,
    budget: u64,
    allocated: u64,
    spent: u64,
    secret: String,
}

struct Treaty {
    id: String,
    local: String,
    peer_node: String,
    peer_domain: String,
    active: bool,
}

pub struct DomainRegistry {
    domains: BTreeMap<String, Domain>,
    members: BTreeMap<String, BTreeSet<String>>,
    retired: BTreeSet<String>,
    risks: BTreeSet<String>,
    treaties: BTreeMap<String, Treaty>,
    seq: u64,
}

impl DomainRegistry {
    pub fn new() -> Self {
        Self {
            domains: BTreeMap::new(),
            members: BTreeMap::new(),
            retired: BTreeSet::new(),
            risks: BTreeSet::new(),
            treaties: BTreeMap::new(),
            seq: 1,
        }
    }

    pub fn create(
        &mut self,
        caller: &str,
        has_create_cap: bool,
        parent: Option<&str>,
        name: &str,
        visibility: Visibility,
        lifecycle: Lifecycle,
        budget: u64,
        secret: &str,
        allow_public_under_private: bool,
    ) -> Result<String, DomainError> {
        if caller.is_empty() || !has_create_cap {
            return Err(DomainError::Denied);
        }
        if !valid_token(name) || secret.contains('\n') || secret.len() > 1024 {
            return Err(DomainError::Inconsistent);
        }
        if self.domains.len() >= MAX_DOMAINS {
            return Err(DomainError::Quota);
        }
        let parent_id = match parent {
            None => None,
            Some("-") | Some("") => None,
            Some(id) => Some(id.to_string()),
        };
        if let Some(ref pid) = parent_id {
            let parent = self.domains.get(pid).ok_or(DomainError::NotFound)?;
            if parent.status != DomainStatus::Active {
                return Err(DomainError::Denied);
            }
            if !self.is_member(pid, caller) && parent.owner != caller {
                return Err(DomainError::Denied);
            }
            let depth = self.depth_of(pid)? + 1;
            if depth > MAX_DEPTH {
                return Err(DomainError::Depth);
            }
            if self.child_count(pid) >= MAX_CHILDREN {
                return Err(DomainError::Quota);
            }
            let free = parent.budget.saturating_sub(parent.allocated).saturating_sub(parent.spent);
            if budget > free {
                return Err(DomainError::Budget);
            }
            if parent.visibility == Visibility::Private
                && visibility == Visibility::Public
                && !allow_public_under_private
            {
                return Err(DomainError::Inconsistent);
            }
            if self.creates_cycle(pid) {
                return Err(DomainError::Cycle);
            }
        }

        let id = self.mint_id(caller, parent_id.as_deref(), name)?;
        if let Some(ref pid) = parent_id {
            let parent = self.domains.get_mut(pid).ok_or(DomainError::NotFound)?;
            parent.allocated = parent.allocated.saturating_add(budget);
        }
        let domain = Domain {
            id: id.clone(),
            name: name.to_string(),
            parent: parent_id,
            creator: caller.to_string(),
            owner: caller.to_string(),
            visibility,
            lifecycle,
            status: DomainStatus::Active,
            budget,
            allocated: 0,
            spent: 0,
            secret: secret.to_string(),
        };
        let mut members = BTreeSet::new();
        members.insert(caller.to_string());
        self.members.insert(id.clone(), members);
        self.domains.insert(id.clone(), domain);
        Ok(id)
    }

    pub fn discover(&self, caller: &str, id: &str) -> Result<DomainView, DomainError> {
        let domain = self.domains.get(id).ok_or(DomainError::NotFound)?;
        if domain.status == DomainStatus::Dissolved || self.hidden_from(caller, domain) {
            return Err(DomainError::NotFound);
        }
        let parent = match &domain.parent {
            Some(pid) => match self.domains.get(pid) {
                Some(parent) if parent.visibility == Visibility::Private && !self.is_member(id, caller) => None,
                Some(parent) if parent.visibility == Visibility::Private => None,
                _ => Some(pid.clone()),
            },
            None => None,
        };
        Ok(DomainView {
            id: domain.id.clone(),
            name: domain.name.clone(),
            parent,
            visibility: domain.visibility,
            lifecycle: domain.lifecycle,
            status: domain.status,
        })
    }

    pub fn list_public(&self) -> Vec<DomainView> {
        let mut out = Vec::new();
        for domain in self.domains.values() {
            if domain.status != DomainStatus::Active || domain.visibility != Visibility::Public {
                continue;
            }
            if self.has_private_ancestor(&domain.id) {
                continue;
            }
            out.push(DomainView {
                id: domain.id.clone(),
                name: domain.name.clone(),
                parent: domain.parent.clone(),
                visibility: domain.visibility,
                lifecycle: domain.lifecycle,
                status: domain.status,
            });
        }
        out
    }

    pub fn read_secret(&self, caller: &str, id: &str) -> Result<String, DomainError> {
        let domain = self.domains.get(id).ok_or(DomainError::NotFound)?;
        if domain.status == DomainStatus::Dissolved {
            return Err(DomainError::NotFound);
        }
        if self.is_parent_owner(caller, domain) && !self.is_member(id, caller) {
            return Err(DomainError::ParentBoundary);
        }
        if !self.is_member(id, caller) {
            return Err(if domain.visibility == Visibility::Public {
                DomainError::Denied
            } else {
                DomainError::NotFound
            });
        }
        Ok(domain.secret.clone())
    }

    pub fn grant_membership(&mut self, caller: &str, id: &str, principal: &str) -> Result<(), DomainError> {
        if !valid_token(principal) {
            return Err(DomainError::Inconsistent);
        }
        let domain = self.domains.get(id).ok_or(DomainError::NotFound)?;
        if domain.status != DomainStatus::Active || domain.owner != caller {
            return Err(DomainError::Denied);
        }
        self.members.entry(id.to_string()).or_default().insert(principal.to_string());
        Ok(())
    }

    pub fn list_children(&self, caller: &str, parent: &str) -> Result<Vec<String>, DomainError> {
        let parent_dom = self.domains.get(parent).ok_or(DomainError::NotFound)?;
        if parent_dom.owner != caller && !self.is_member(parent, caller) {
            return Err(if parent_dom.visibility == Visibility::Public {
                DomainError::Denied
            } else {
                DomainError::NotFound
            });
        }
        let mut ids = Vec::new();
        for domain in self.domains.values() {
            if domain.status == DomainStatus::Active && domain.parent.as_deref() == Some(parent) {
                ids.push(domain.id.clone());
            }
        }
        Ok(ids)
    }

    pub fn public_catalog(&self) -> String {
        let mut rows: Vec<String> = self
            .list_public()
            .iter()
            .map(|view| format!("{}|{}", view.id, view.name))
            .collect();
        rows.sort();
        rows.join("\n")
    }

    pub fn restrict(&mut self, caller: &str, id: &str, new_secret: &str) -> Result<(), DomainError> {
        if !valid_secret(new_secret) {
            return Err(DomainError::Inconsistent);
        }
        let domain = self.domains.get(id).ok_or(DomainError::NotFound)?;
        if domain.status != DomainStatus::Active || domain.owner != caller {
            return Err(DomainError::Denied);
        }
        if domain.visibility == Visibility::Private {
            return Err(DomainError::Conflict);
        }
        self.risks.insert(id.to_string());
        let domain = self.domains.get_mut(id).ok_or(DomainError::NotFound)?;
        domain.visibility = Visibility::Private;
        domain.secret = new_secret.to_string();
        Ok(())
    }

    pub fn exposure_risks(&self) -> Vec<String> {
        self.risks.iter().cloned().collect()
    }

    pub fn parent_of(&self, id: &str) -> Option<String> {
        self.domains.get(id).and_then(|domain| domain.parent.clone())
    }

    pub fn open_treaty(
        &mut self,
        caller: &str,
        local: &str,
        peer_node: &str,
        peer_domain: &str,
    ) -> Result<String, DomainError> {
        self.lateral_root(caller, local, true)?;
        if !valid_token(peer_node) || !valid_token(peer_domain) || peer_domain == local {
            return Err(DomainError::Inconsistent);
        }
        let id = self.mint_id(caller, Some(local), peer_domain)?;
        self.treaties.insert(
            id.clone(),
            Treaty {
                id: id.clone(),
                local: local.to_string(),
                peer_node: peer_node.to_string(),
                peer_domain: peer_domain.to_string(),
                active: true,
            },
        );
        Ok(id)
    }

    pub fn accept_lateral(
        &mut self,
        local: &str,
        peer_node: &str,
        peer_domain: &str,
        treaty_id: &str,
    ) -> Result<(), DomainError> {
        self.lateral_root("", local, false)?;
        if !valid_token(peer_node) || !valid_token(peer_domain) || !valid_token(treaty_id) {
            return Err(DomainError::Inconsistent);
        }
        if self.treaties.contains_key(treaty_id) {
            return Err(if self.treaties.get(treaty_id).is_some_and(|t| t.active) {
                DomainError::Conflict
            } else {
                DomainError::Conflict
            });
        }
        self.treaties.insert(
            treaty_id.to_string(),
            Treaty {
                id: treaty_id.to_string(),
                local: local.to_string(),
                peer_node: peer_node.to_string(),
                peer_domain: peer_domain.to_string(),
                active: true,
            },
        );
        Ok(())
    }

    pub fn revoke_treaty(&mut self, caller: &str, treaty_id: &str) -> Result<(), DomainError> {
        let treaty = self.treaties.get(treaty_id).ok_or(DomainError::NotFound)?;
        let local = treaty.local.clone();
        self.lateral_root(caller, &local, true)?;
        let treaty = self.treaties.get_mut(treaty_id).ok_or(DomainError::NotFound)?;
        treaty.active = false;
        Ok(())
    }

    pub fn treaty_active(&self, treaty_id: &str) -> bool {
        self.treaties.get(treaty_id).is_some_and(|treaty| treaty.active)
    }

    pub fn spend(&mut self, caller: &str, id: &str, amount: u64) -> Result<(), DomainError> {
        if !self.is_member(id, caller) {
            return Err(DomainError::Denied);
        }
        let domain = self.domains.get_mut(id).ok_or(DomainError::NotFound)?;
        if domain.status != DomainStatus::Active {
            return Err(DomainError::Denied);
        }
        let room = domain.budget.saturating_sub(domain.allocated).saturating_sub(domain.spent);
        if amount > room {
            return Err(DomainError::Budget);
        }
        domain.spent = domain.spent.saturating_add(amount);
        Ok(())
    }

    pub fn dissolve(&mut self, caller: &str, id: &str) -> Result<(), DomainError> {
        let (parent, budget, owner) = {
            let domain = self.domains.get(id).ok_or(DomainError::NotFound)?;
            if domain.owner != caller {
                return Err(DomainError::Denied);
            }
            if domain.allocated > 0 {
                return Err(DomainError::Inconsistent);
            }
            (domain.parent.clone(), domain.budget, domain.owner.clone())
        };
        let _ = owner;
        if let Some(pid) = parent {
            if let Some(parent) = self.domains.get_mut(&pid) {
                parent.allocated = parent.allocated.saturating_sub(budget);
            }
        }
        if let Some(domain) = self.domains.get_mut(id) {
            domain.status = DomainStatus::Dissolved;
            domain.secret.clear();
        }
        self.members.remove(id);
        self.retired.insert(id.to_string());
        Ok(())
    }

    pub fn export_store(&self) -> String {
        let mut lines = Vec::new();
        for domain in self.domains.values() {
            let parent = domain.parent.as_deref().unwrap_or("-");
            let members = self
                .members
                .get(&domain.id)
                .map(|set| {
                    let mut names: Vec<&str> = set.iter().map(String::as_str).collect();
                    names.sort_unstable();
                    names.join(",")
                })
                .unwrap_or_default();
            let secret = Base64::encode_string(domain.secret.as_bytes());
            lines.push(format!(
                "v1|{}|{}|{}|{}|{}|{}|{}|{}|{}|{}|{}|{}|{}",
                domain.id,
                parent,
                domain.name,
                domain.creator,
                domain.owner,
                vis_tag(domain.visibility),
                life_tag(domain.lifecycle),
                status_tag(domain.status),
                domain.budget,
                domain.allocated,
                domain.spent,
                members,
                secret,
            ));
        }
        for id in &self.retired {
            if !self.domains.contains_key(id) {
                lines.push(format!("retired|{id}"));
            }
        }
        for id in &self.risks {
            lines.push(format!("risk|{id}"));
        }
        for treaty in self.treaties.values() {
            lines.push(format!(
                "treaty|{}|{}|{}|{}|{}",
                treaty.id,
                treaty.local,
                treaty.peer_node,
                treaty.peer_domain,
                if treaty.active { "1" } else { "0" }
            ));
        }
        lines.push(format!("seq|{}", self.seq));
        lines.join("\n")
    }

    pub fn import_store(&mut self, text: &str) -> Result<(), DomainError> {
        let mut fresh = DomainRegistry::new();
        for line in text.lines() {
            if line.is_empty() {
                continue;
            }
            if let Some(id) = line.strip_prefix("retired|") {
                fresh.retired.insert(id.to_string());
                continue;
            }
            if let Some(n) = line.strip_prefix("seq|") {
                fresh.seq = n.parse().map_err(|_| DomainError::BadRecord)?;
                continue;
            }
            if let Some(id) = line.strip_prefix("risk|") {
                if !valid_token(id) {
                    return Err(DomainError::BadRecord);
                }
                fresh.risks.insert(id.to_string());
                continue;
            }
            if let Some(rest) = line.strip_prefix("treaty|") {
                let p: Vec<&str> = rest.split('|').collect();
                if p.len() != 5 || p[4] != "0" && p[4] != "1" {
                    return Err(DomainError::BadRecord);
                }
                fresh.treaties.insert(
                    p[0].to_string(),
                    Treaty {
                        id: p[0].to_string(),
                        local: p[1].to_string(),
                        peer_node: p[2].to_string(),
                        peer_domain: p[3].to_string(),
                        active: p[4] == "1",
                    },
                );
                continue;
            }
            let p: Vec<&str> = line.split('|').collect();
            if p.len() != 14 || p[0] != "v1" {
                return Err(DomainError::BadRecord);
            }
            let secret_bytes = Base64::decode_vec(p[13]).map_err(|_| DomainError::BadRecord)?;
            let secret = String::from_utf8(secret_bytes).map_err(|_| DomainError::BadRecord)?;
            let id = p[1].to_string();
            let mut members = BTreeSet::new();
            if !p[12].is_empty() {
                for name in p[12].split(',') {
                    if !name.is_empty() {
                        members.insert(name.to_string());
                    }
                }
            }
            fresh.members.insert(id.clone(), members);
            fresh.domains.insert(
                id.clone(),
                Domain {
                    id,
                    name: p[3].to_string(),
                    parent: if p[2] == "-" { None } else { Some(p[2].to_string()) },
                    creator: p[4].to_string(),
                    owner: p[5].to_string(),
                    visibility: parse_vis(p[6])?,
                    lifecycle: parse_life(p[7])?,
                    status: parse_status(p[8])?,
                    budget: p[9].parse().map_err(|_| DomainError::BadRecord)?,
                    allocated: p[10].parse().map_err(|_| DomainError::BadRecord)?,
                    spent: p[11].parse().map_err(|_| DomainError::BadRecord)?,
                    secret,
                },
            );
        }
        *self = fresh;
        Ok(())
    }

    fn mint_id(&mut self, caller: &str, parent: Option<&str>, name: &str) -> Result<String, DomainError> {
        for _ in 0..8 {
            let seq = self.seq;
            self.seq = self.seq.saturating_add(1);
            let material = format!("{seq}|{caller}|{}|{name}", parent.unwrap_or("-"));
            let id = sha256_hex(material.as_bytes());
            let id = id[..32].to_string();
            if !self.domains.contains_key(&id) && !self.retired.contains(&id) {
                return Ok(id);
            }
        }
        Err(DomainError::Conflict)
    }

    fn is_member(&self, id: &str, caller: &str) -> bool {
        self.members.get(id).is_some_and(|set| set.contains(caller))
    }

    fn is_parent_owner(&self, caller: &str, domain: &Domain) -> bool {
        domain
            .parent
            .as_ref()
            .and_then(|pid| self.domains.get(pid))
            .is_some_and(|parent| parent.owner == caller)
    }

    fn hidden_from(&self, caller: &str, domain: &Domain) -> bool {
        if self.is_member(&domain.id, caller) {
            return false;
        }
        if domain.visibility != Visibility::Public || self.has_private_ancestor(&domain.id) {
            return true;
        }
        false
    }

    fn has_private_ancestor(&self, id: &str) -> bool {
        let mut current = self.domains.get(id).and_then(|d| d.parent.clone());
        let mut guard = 0;
        while let Some(pid) = current {
            if guard > MAX_DEPTH + 1 {
                return true;
            }
            guard += 1;
            match self.domains.get(&pid) {
                Some(parent) if parent.visibility == Visibility::Private => return true,
                Some(parent) => current = parent.parent.clone(),
                None => return true,
            }
        }
        false
    }

    fn depth_of(&self, id: &str) -> Result<u32, DomainError> {
        let mut depth = 1u32;
        let mut current = Some(id.to_string());
        let mut seen = BTreeSet::new();
        while let Some(cid) = current {
            if !seen.insert(cid.clone()) {
                return Err(DomainError::Cycle);
            }
            current = self.domains.get(&cid).and_then(|d| d.parent.clone());
            if current.is_some() {
                depth += 1;
                if depth > MAX_DEPTH {
                    return Err(DomainError::Depth);
                }
            }
        }
        Ok(depth)
    }

    fn child_count(&self, parent: &str) -> u32 {
        self.domains
            .values()
            .filter(|d| d.status == DomainStatus::Active && d.parent.as_deref() == Some(parent))
            .count() as u32
    }

    fn creates_cycle(&self, parent: &str) -> bool {
        self.depth_of(parent).is_err()
    }

    fn lateral_root(&self, caller: &str, id: &str, require_owner: bool) -> Result<(), DomainError> {
        let domain = self.domains.get(id).ok_or(DomainError::NotFound)?;
        if domain.status != DomainStatus::Active || domain.parent.is_some() {
            return Err(DomainError::Denied);
        }
        if require_owner && domain.owner != caller {
            return Err(DomainError::Denied);
        }
        Ok(())
    }
}

impl Default for DomainRegistry {
    fn default() -> Self {
        Self::new()
    }
}

fn valid_secret(value: &str) -> bool {
    !value.is_empty() && !value.contains('\n') && value.len() <= 1024
}

fn valid_token(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 64
        && value.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
}

fn vis_tag(v: Visibility) -> &'static str {
    match v {
        Visibility::Public => "public",
        Visibility::Restricted => "restricted",
        Visibility::Private => "private",
    }
}

fn life_tag(v: Lifecycle) -> &'static str {
    match v {
        Lifecycle::Temporary => "temporary",
        Lifecycle::Persistent => "persistent",
        Lifecycle::TaskBound => "task",
        Lifecycle::SessionBound => "session",
        Lifecycle::ContractBound => "contract",
    }
}

fn status_tag(v: DomainStatus) -> &'static str {
    match v {
        DomainStatus::Active => "active",
        DomainStatus::Suspended => "suspended",
        DomainStatus::Dissolved => "dissolved",
    }
}

fn parse_vis(v: &str) -> Result<Visibility, DomainError> {
    match v {
        "public" => Ok(Visibility::Public),
        "restricted" => Ok(Visibility::Restricted),
        "private" => Ok(Visibility::Private),
        _ => Err(DomainError::BadRecord),
    }
}

fn parse_life(v: &str) -> Result<Lifecycle, DomainError> {
    match v {
        "temporary" => Ok(Lifecycle::Temporary),
        "persistent" => Ok(Lifecycle::Persistent),
        "task" => Ok(Lifecycle::TaskBound),
        "session" => Ok(Lifecycle::SessionBound),
        "contract" => Ok(Lifecycle::ContractBound),
        _ => Err(DomainError::BadRecord),
    }
}

fn parse_status(v: &str) -> Result<DomainStatus, DomainError> {
    match v {
        "active" => Ok(DomainStatus::Active),
        "suspended" => Ok(DomainStatus::Suspended),
        "dissolved" => Ok(DomainStatus::Dissolved),
        _ => Err(DomainError::BadRecord),
    }
}
