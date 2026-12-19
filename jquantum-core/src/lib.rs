//! JQuantum 的纯内核：Python 客户端把 Qiskit 电路压缩成 `structure.json`（门序列与重复模式）
//! 与 `params.json`（每个门的参数），这里校验结构、生成 QuEST C++ 程序、计算集群能跑多大的电路。
//!
//! 生成的 C++ 会被编译并在集群上执行，所以结构里的每个名字都必须来自白名单或是合法标识符：
//! Go 版把模式名原样拼进 C++，等于允许任意代码执行；这里修正了。

pub mod codegen;

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

pub use codegen::generate;

/// 任务状态。数值与 Go 版一致（数据库与 Python 客户端都用它）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum JobState {
    RunningError = -2,
    CompilationError = -1,
    Queued = 0,
    Processing = 1,
    Finished = 2,
}

impl JobState {
    pub fn from_code(code: i16) -> Option<Self> {
        Some(match code {
            -2 => Self::RunningError,
            -1 => Self::CompilationError,
            0 => Self::Queued,
            1 => Self::Processing,
            2 => Self::Finished,
            _ => return None,
        })
    }

    pub fn describe(self) -> &'static str {
        match self {
            Self::Queued => "job is queued",
            Self::Processing => "job is still processing",
            Self::CompilationError => "job encountered compilation error",
            Self::RunningError => "job encountered running error",
            Self::Finished => "job is finished",
        }
    }
}

/// 序列或模式中的一项：一个门名，或者对门/模式的重复引用。
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
#[serde(untagged)]
pub enum Element {
    Gate(String),
    Ref {
        #[serde(rename = "ref")]
        name: String,
        #[serde(default = "one")]
        count: u64,
    },
}

fn one() -> u64 {
    1
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct Pattern {
    pub content: Vec<Element>,
    /// 一次模式展开后的门数。
    pub total: u64,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct Circuit {
    #[serde(default = "default_shots")]
    pub shots: u64,
    pub num_qubits: u64,
    #[serde(default)]
    pub patterns: BTreeMap<String, Pattern>,
    pub sequence: Vec<Element>,
}

fn default_shots() -> u64 {
    1024
}

pub const MAX_QUBITS: u64 = 64;
const MAX_SHOTS: u64 = 1_000_000;
const MAX_GATES: u64 = 100_000_000;

fn identifier(name: &str) -> bool {
    let mut chars = name.chars();
    chars.next().is_some_and(|c| c.is_ascii_alphabetic() || c == '_')
        && chars.all(|c| c.is_ascii_alphanumeric() || c == '_')
        && name.len() <= 64
}

impl Circuit {
    pub fn parse(json: &[u8]) -> Result<Self, String> {
        let c: Self = serde_json::from_slice(json).map_err(|e| format!("invalid structure.json: {e}"))?;
        c.validate()?;
        Ok(c)
    }

    /// 结构完整性：门在白名单里，模式名是标识符，模式里只引用门，`total` 与内容一致，规模有上限。
    pub fn validate(&self) -> Result<(), String> {
        if !(1..=MAX_QUBITS).contains(&self.num_qubits) {
            return Err(format!("num_qubits must be 1..={MAX_QUBITS}"));
        }
        if !(1..=MAX_SHOTS).contains(&self.shots) {
            return Err(format!("shots must be 1..={MAX_SHOTS}"));
        }
        if self.sequence.is_empty() {
            return Err("sequence has no gates".into());
        }
        for (name, p) in &self.patterns {
            if !identifier(name) {
                return Err(format!("pattern name {name:?} is not an identifier"));
            }
            let mut gates = 0u64;
            for e in &p.content {
                let (gate, count) = match e {
                    Element::Gate(g) => (g, 1),
                    Element::Ref { name, count } => (name, *count),
                };
                if !codegen::is_gate(gate) {
                    return Err(format!("pattern {name} uses {gate:?}, which is not a supported gate"));
                }
                gates = gates.saturating_add(count);
            }
            if p.content.is_empty() || gates != p.total {
                return Err(format!(
                    "pattern {name} declares {} gates but contains {gates}",
                    p.total
                ));
            }
        }
        let mut gates = 0u64;
        for e in &self.sequence {
            gates = gates.saturating_add(match e {
                Element::Gate(g) if codegen::is_gate(g) => 1,
                Element::Ref { name, count } if *count >= 1 && codegen::is_gate(name) => *count,
                Element::Ref { name, count } if *count >= 1 => {
                    let p = self
                        .patterns
                        .get(name)
                        .ok_or_else(|| format!("{name:?} is neither a gate nor a pattern"))?;
                    p.total.saturating_mul(*count)
                }
                Element::Gate(g) => return Err(format!("{g:?} is not a supported gate")),
                Element::Ref { name, .. } => return Err(format!("{name} has a zero repeat count")),
            });
        }
        if gates > MAX_GATES {
            return Err(format!("circuit has more than {MAX_GATES} gates"));
        }
        Ok(())
    }
}

// ───────────────────────────── 集群容量 ─────────────────────────────

/// 一个计算节点（一个 worker Pod）报告的资源。
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Node {
    pub ip: String,
    pub cpus: u64,
    pub mem_bytes: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Capacity {
    #[serde(rename = "totalCpu")]
    pub total_cpu: u64,
    #[serde(rename = "totalMem")]
    pub total_mem: u64,
    #[serde(rename = "maxQubits")]
    pub max_qubits: u64,
    pub nodes: u64,
    /// MPI 进程数：QuEST 要求 2 的幂。
    #[serde(skip)]
    pub processes: u64,
}

/// 每个节点留一个核给系统，进程数取不超过总槽位的最大 2 的幂；
/// 状态向量每个振幅 16 字节，所以能放下的比特数是 log2(总内存 / 16)。
pub fn capacity(nodes: &[Node]) -> Capacity {
    let slots: u64 = nodes.iter().map(|n| n.cpus.saturating_sub(1).max(1)).sum();
    let total_mem: u64 = nodes.iter().map(|n| n.mem_bytes).sum();
    let amplitudes = total_mem / 16;
    Capacity {
        total_cpu: nodes.iter().map(|n| n.cpus).sum(),
        total_mem,
        max_qubits: if amplitudes == 0 {
            0
        } else {
            u64::from(amplitudes.ilog2())
        },
        nodes: nodes.len() as u64,
        processes: if slots == 0 { 0 } else { 1 << slots.ilog2() },
    }
}

/// MPI hostfile：每个节点一行 `ip slots=n`。
pub fn hostfile(nodes: &[Node]) -> String {
    nodes
        .iter()
        .map(|n| format!("{} slots={}\n", n.ip, n.cpus.saturating_sub(1).max(1)))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    pub fn circuit(json: &str) -> Result<Circuit, String> {
        Circuit::parse(json.as_bytes())
    }

    #[test]
    fn accepts_python_client_structures() {
        let c = circuit(
            r#"{"shots": 100, "num_qubits": 3,
                "patterns": {"P0": {"content": ["h", {"ref": "cx", "count": 2}], "total": 3, "count": 4}},
                "sequence": ["x", {"ref": "P0", "count": 4}, {"ref": "h", "count": 3}]}"#,
        )
        .unwrap();
        assert_eq!(c.patterns["P0"].total, 3);
    }

    #[test]
    fn rejects_code_injection_and_unknown_gates() {
        let evil = r#"{"num_qubits": 1, "patterns": {"x(){system(\"id\");} void y": {"content": ["h"], "total": 1}},
                       "sequence": ["h"]}"#;
        assert!(circuit(evil).unwrap_err().contains("identifier"));
        assert!(circuit(r#"{"num_qubits": 1, "sequence": ["system"]}"#).is_err());
        assert!(circuit(r#"{"num_qubits": 1, "sequence": []}"#).is_err());
        assert!(circuit(r#"{"num_qubits": 65, "sequence": ["h"]}"#).is_err());
        let wrong_total = r#"{"num_qubits": 1, "patterns": {"P": {"content": ["h"], "total": 2}}, "sequence": ["h"]}"#;
        assert!(circuit(wrong_total).is_err());
        let nested = r#"{"num_qubits": 1, "patterns": {"A": {"content": ["h"], "total": 1},
                         "B": {"content": [{"ref": "A"}], "total": 1}}, "sequence": ["h"]}"#;
        assert!(circuit(nested).is_err(), "模式里只能引用门");
    }

    #[test]
    fn capacity_matches_go_formula() {
        let gib = 1u64 << 30;
        let nodes = [
            Node {
                ip: "10.0.0.1".into(),
                cpus: 8,
                mem_bytes: 30 * gib,
            },
            Node {
                ip: "10.0.0.2".into(),
                cpus: 4,
                mem_bytes: 14 * gib,
            },
        ];
        let c = capacity(&nodes);
        // 槽位 7 + 3 = 10 → 8 个进程；44 GiB / 16 = 2^31.46 → 31 比特
        assert_eq!((c.processes, c.max_qubits, c.total_cpu), (8, 31, 12));
        assert_eq!(hostfile(&nodes), "10.0.0.1 slots=7\n10.0.0.2 slots=3\n");
        assert_eq!(capacity(&[]).processes, 0);
    }
}
