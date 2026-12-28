//! 别名：服务器、服务与流量图上的每个点，都能换一个自己认得的名字。
//!
//! 别处不必知道有这回事：重读配置时就把别名放进 `name`、原名留在 `original`，列表、告警与通知自然都用别名。

use std::collections::HashMap;
use std::sync::Arc;

use argus_core::mesh::Node;
use axum::Router;
use axum::extract::State;
use axum::routing::put;
use hermes::http::{AppError, AppResult, Body, Data, activity, done};
use serde::Deserialize;
use serde_json::Value;
use sqlx::PgPool;

use crate::session::Me;
use crate::{Argus, World};

/// 流量图上的点很多，允许的比别的东西宽。
const MOST: usize = 1000;

/// (账户, 东西) → 别名。东西写作 `server:3`、`service:5`，或图上那个点的 id。
pub(crate) type Aliases = HashMap<(i64, String), String>;

pub fn routes() -> Router<Arc<Argus>> {
    Router::new().route("/api/v1/alias", activity("argus.alias.set", put(set)))
}

pub(crate) async fn load(db: &PgPool) -> sqlx::Result<Aliases> {
    let rows: Vec<(i64, String, String)> = sqlx::query_as("SELECT owner_id, thing, name FROM argus.alias")
        .fetch_all(db)
        .await?;
    Ok(rows.into_iter().map(|(o, thing, name)| ((o, thing), name)).collect())
}

impl World {
    pub(crate) fn alias(&self, owner: i64, thing: &str) -> Option<&str> {
        self.aliases.get(&(owner, thing.to_owned())).map(|s| &s[..])
    }

    /// 把别名写到服务器与服务身上；在它们从库里重读之后调用。
    pub(crate) fn apply_aliases(&mut self) {
        for s in self.servers.values_mut() {
            if let Some(n) = self.aliases.get(&(s.owner, format!("server:{}", s.id))) {
                s.name.clone_from(n);
            }
        }
        for s in self.services.values_mut() {
            if let Some(n) = self.aliases.get(&(s.owner, format!("service:{}", s.id))) {
                s.name.clone_from(n);
            }
        }
    }

    fn has(&self, owner: i64, thing: &str) -> bool {
        let id = |kind: &str| thing.strip_prefix(kind).and_then(|v| v.parse::<i64>().ok());
        if let Some(id) = id("server:") {
            return self.servers.get(&id).is_some_and(|s| s.owner == owner);
        }
        if let Some(id) = id("service:") {
            return self.services.get(&id).is_some_and(|s| s.owner == owner);
        }
        // 图上的点来来去去，认得写法就行；机器上的点得是他的机器
        match Node::parse(thing) {
            Some(Node::Site(at, _) | Node::Port(at, _)) => self.servers.get(&at).is_some_and(|s| s.owner == owner),
            n => n.is_some(),
        }
    }
}

#[derive(Deserialize)]
struct Wanted {
    thing: String,
    /// 空 = 用回原名。
    alias: String,
}

async fn set(State(a): State<Arc<Argus>>, me: Me, Body(w): Body<Wanted>) -> AppResult<Data<Value>> {
    let name = w.alias.trim();
    if name.chars().count() > 60 || name.contains(char::is_control) {
        return Err(AppError::Invalid);
    }
    {
        let world = a.world();
        if !world.has(me.owner, &w.thing) {
            return Err(AppError::NotFound);
        }
        if !name.is_empty() && world.aliases.keys().filter(|(o, _)| *o == me.owner).count() >= MOST {
            return Err(AppError::Conflict);
        }
    }
    let sql = match name {
        "" => "DELETE FROM argus.alias WHERE owner_id = $1 AND thing = $2 AND $3 = ''",
        _ => {
            "INSERT INTO argus.alias (owner_id, thing, name) VALUES ($1, $2, $3)
             ON CONFLICT (owner_id, thing) DO UPDATE SET name = excluded.name"
        }
    };
    let q = sqlx::query(sql).bind(me.owner).bind(&w.thing).bind(name);
    q.execute(&a.db).await?;
    a.reload().await?;
    Ok(done())
}

#[cfg(test)]
pub(crate) mod tests {
    use crate::flow::Browser;
    use axum::http::StatusCode;
    use serde_json::json;

    /// 起了别名，列表与流量图都改口；原名还在，清掉就回来。
    pub(crate) async fn aliases_show_everywhere(
        b: &Browser,
        stranger: &Browser,
        server: i64,
        service: i64,
        site: &str,
    ) {
        let alias = async |who: &Browser, thing: &str, alias: &str| {
            let body = json!({ "thing": thing, "alias": alias });
            who.call("PUT", "/api/v1/alias", Some(body)).await.status
        };
        let things = [
            (format!("server:{server}"), "东京"),
            (format!("service:{service}"), "官网"),
            (site.to_owned(), "商店门面"),
            ("jus/shop".to_owned(), "商店"),
        ];
        for (thing, name) in &things {
            assert_eq!(alias(b, thing, name).await, StatusCode::OK, "{thing}");
        }
        let seen = b.get("/api/v1/snapshot").await;
        let (s, v) = (&seen["servers"][0], &seen["services"][0]);
        assert_eq!((&s["name"], &s["original"]), (&json!("东京"), &json!("tokyo")));
        assert_eq!(v["name"], "官网");
        let g = b.get("/api/v1/traffic?range=1h").await;
        let node = |id: &str| g["nodes"].as_array().unwrap().iter().find(|n| n["id"] == id).unwrap();
        assert_eq!(
            (&node(site)["name"], &node(site)["on"]),
            (&json!("商店门面"), &json!(["东京"]))
        );
        let shop = node("jus/shop");
        assert_eq!((&shop["name"], &shop["original"]), (&json!("商店"), &json!("shop")));
        assert_eq!(shop["on"].as_array().unwrap().len(), 1, "{shop}");

        assert_eq!(alias(stranger, &things[0].0, "x").await, StatusCode::NOT_FOUND);
        assert_eq!(alias(stranger, site, "x").await, StatusCode::NOT_FOUND);
        assert_eq!(alias(b, "no such thing", "x").await, StatusCode::NOT_FOUND);
        assert_eq!(alias(b, &things[0].0, &"长".repeat(61)).await, StatusCode::BAD_REQUEST);
        for (thing, _) in &things {
            assert_eq!(alias(b, thing, " ").await, StatusCode::OK);
        }
        assert_eq!(b.get("/api/v1/snapshot").await["servers"][0]["name"], "tokyo");
    }
}
