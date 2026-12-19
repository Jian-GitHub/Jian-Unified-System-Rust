//! 电路 → QuEST C++ 程序。门表是数据：每个门一段 C++，`{p}` 是这个门的参数数组。
//!
//! 与 Go 版相比修了几处会让编译失败或结果错误的地方：`u` 门里残留的 Python 占位符、`sx` 门里的变量声明、
//! `cu3` 门矩阵少一层大括号、`mcy`/`mcz` 多传了一个参数、缺少 `<iostream>`；另外每个模式的参数下标从 0 开始（Go 版跨模式累加，第二个模式会越界）。

use crate::{Circuit, Element};

/// (门名, 注释, C++ 语句)。
const GATES: &[(&str, &str, &[&str])] = &[
    ("h", "H门", &["applyHadamard(qureg, {p}[0]);"]),
    ("x", "X门", &["applyPauliX(qureg, {p}[0]);"]),
    ("y", "Y门", &["applyPauliY(qureg, {p}[0]);"]),
    ("z", "Z门", &["applyPauliZ(qureg, {p}[0]);"]),
    ("s", "S门", &["applyS(qureg, {p}[0]);"]),
    (
        "sdg",
        "S†门",
        &["applyDiagMatr1(qureg, {p}[0], getDiagMatr1({1, -1_i}));"],
    ),
    ("t", "T门", &["applyT(qureg, {p}[0]);"]),
    (
        "tdg",
        "T†门",
        &["applyDiagMatr1(qureg, {p}[0], getDiagMatr1({1, 1/sqrt(2) - 1_i/sqrt(2)}));"],
    ),
    ("id", "恒等门", &[]),
    (
        "sx",
        "√X门",
        &["applyCompMatr1(qureg, {p}[0], getCompMatr1({ {0.5+0.5_i, 0.5-0.5_i}, {0.5-0.5_i, 0.5+0.5_i} }));"],
    ),
    (
        "sxdg",
        "√X†门",
        &["applyCompMatr1(qureg, {p}[0], getCompMatr1({ {0.5-0.5_i, 0.5+0.5_i}, {0.5+0.5_i, 0.5-0.5_i} }));"],
    ),
    ("rx", "RX门", &["applyRotateX(qureg, {p}[0], {p}[1]);"]),
    ("ry", "RY门", &["applyRotateY(qureg, {p}[0], {p}[1]);"]),
    ("rz", "RZ门", &["applyRotateZ(qureg, {p}[0], {p}[1]);"]),
    (
        "p",
        "P相位门",
        &["applyDiagMatr1(qureg, {p}[0], getDiagMatr1({1, exp(1_i*(double){p}[1])}));"],
    ),
    (
        "u",
        "U门",
        &[
            "applyCompMatr1(qureg, {p}[0], getCompMatr1({{cos(((double){p}[1])/2), -exp(1_i*((double){p}[3])) * sin(((double){p}[1])/2)}, {exp(1_i*(double){p}[2]) * sin(((double){p}[1])/2), exp(1_i*((double){p}[2]+(double){p}[3])) * cos(((double){p}[1])/2)}}));",
        ],
    ),
    (
        "cx",
        "CNOT门",
        &["applyControlledMultiQubitNot(qureg, {p}[0], ((vector<int>) {p}[1]).data(), 1);"],
    ),
    ("cz", "CZ门", &["applyControlledPauliZ(qureg, {p}[0], {p}[1]);"]),
    ("cy", "CY门", &["applyControlledPauliY(qureg, {p}[0], {p}[1]);"]),
    ("ch", "CH门", &["applyControlledHadamard(qureg, {p}[0], {p}[1]);"]),
    ("swap", "SWAP门", &["applySwap(qureg, {p}[0], {p}[1]);"]),
    (
        "iswap",
        "iSWAP门",
        &[
            "applyCompMatr2(qureg, {p}[0], {p}[1], getCompMatr2({{1, 0, 0, 0},{0, 0, 1_i, 0},{0, 1_i, 0, 0},{0, 0, 0, 1}}));",
        ],
    ),
    (
        "crx",
        "控制RX门",
        &["applyControlledRotateX(qureg, {p}[0], {p}[1], {p}[2]);"],
    ),
    (
        "cry",
        "控制RY门",
        &["applyControlledRotateY(qureg, {p}[0], {p}[1], {p}[2]);"],
    ),
    (
        "crz",
        "控制RZ门",
        &["applyControlledRotateZ(qureg, {p}[0], {p}[1], {p}[2]);"],
    ),
    (
        "cu1",
        "控制U1门",
        &["applyControlledDiagMatr1(qureg, {p}[0], {p}[1], getDiagMatr1({1, exp(1_i*(double){p}[2])}));"],
    ),
    (
        "cu3",
        "控制U3门",
        &[
            "applyControlledCompMatr1(qureg, {p}[0], {p}[1], getCompMatr1({{cos(((double){p}[2])/2), -exp(1_i*(double){p}[4]) * sin(((double){p}[2])/2)}, {exp(1_i*(double){p}[3]) * sin(((double){p}[2])/2), exp(1_i*((double){p}[3]+(double){p}[4])) * cos(((double){p}[2])/2)}}));",
        ],
    ),
    (
        "rxx",
        "RXX门",
        &[
            "applyRotateX(qureg, {p}[0], {p}[2]);",
            "applyRotateX(qureg, {p}[1], {p}[2]);",
            "applyControlledPhaseGadget(qureg, {p}[0], ((vector<int>) {{p}[1]}).data(), 1, -(double){p}[2]);",
        ],
    ),
    (
        "ryy",
        "RYY门",
        &[
            "applyRotateY(qureg, {p}[0], {p}[2]);",
            "applyRotateY(qureg, {p}[1], {p}[2]);",
            "applyControlledPhaseGadget(qureg, {p}[0], ((vector<int>) {{p}[1]}).data(), 1, -(double){p}[2]);",
        ],
    ),
    (
        "rzz",
        "RZZ门",
        &["applyControlledPhaseGadget(qureg, {p}[0], ((vector<int>) {{p}[1]}).data(), 1, {p}[2]);"],
    ),
    (
        "rzx",
        "RZX门",
        &[
            "applyHadamard(qureg, {p}[1]);",
            "applyControlledPhaseGadget(qureg, {p}[0], ((vector<int>) {{p}[1]}).data(), 1, {p}[2]);",
            "applyHadamard(qureg, {p}[1]);",
        ],
    ),
    (
        "ccx",
        "Toffoli门",
        &[
            "applyMultiControlledMultiQubitNot(qureg, ((vector<int>) {p}[0]).data(), 2, ((vector<int>) {p}[1]).data(), 1);",
        ],
    ),
    (
        "cswap",
        "Fredkin门",
        &["applyControlledSwap(qureg, {p}[0], {p}[1], {p}[2]);"],
    ),
    (
        "mcx",
        "多控制X门",
        &[
            "applyMultiControlledMultiQubitNot(qureg, ((vector<int>) {p}[0]).data(), {p}[1], ((vector<int>) {p}[2]).data(), 1);",
        ],
    ),
    (
        "mcy",
        "多控制Y门",
        &["applyMultiControlledPauliY(qureg, ((vector<int>) {p}[0]).data(), {p}[1], {p}[2]);"],
    ),
    (
        "mcz",
        "多控制Z门",
        &["applyMultiControlledPauliZ(qureg, ((vector<int>) {p}[0]).data(), {p}[1], {p}[2]);"],
    ),
    (
        "mcp",
        "多控制相位门",
        &[
            "applyMultiControlledDiagMatr1(qureg, ((vector<int>) {p}[0]).data(), {p}[1], {p}[2], getDiagMatr1({1, exp(1_i*(double){p}[3])}));",
        ],
    ),
];

pub fn is_gate(name: &str) -> bool {
    GATES.iter().any(|(g, _, _)| *g == name)
}

/// 一个门的 C++ 片段。`index` 是参数数组的下标表达式（"0" 或循环变量 "i"）。
fn gate(name: &str, indent: usize, index: &str) -> String {
    let (_, comment, lines) = GATES.iter().find(|(g, _, _)| *g == name).expect("validated gate");
    let pad = "\t".repeat(indent);
    let p = format!("params[{index}]");
    let mut out = format!("{pad}// {comment}\n");
    for line in *lines {
        out.push_str(&pad);
        out.push_str(&line.replace("{p}", &p));
        out.push('\n');
    }
    out
}

fn pattern_fn(name: &str) -> String {
    format!("pattern_{name}")
}

fn patterns(c: &Circuit) -> String {
    if c.patterns.is_empty() {
        return "// 无重复模式\n".into();
    }
    let mut head = String::from("// 重复模式函数声明\n");
    let mut body = String::from("\n// 重复模式函数实现\n");
    for (name, p) in &c.patterns {
        let f = pattern_fn(name);
        head.push_str(&format!("void {f}(Qureg& qureg, const Params& pattern_params);\n"));
        body.push_str(&format!(
            "void {f}(Qureg& qureg, const Params& pattern_params) {{\n\tParams params;\n"
        ));
        let mut index = 0u64;
        for e in &p.content {
            match e {
                Element::Gate(g) => {
                    body.push_str(&format!(
                        "\n\tparams = {{}};\n\tparams.push_back(pattern_params[{index}]);\n"
                    ));
                    body.push_str(&gate(g, 1, "0"));
                    index += 1;
                }
                Element::Ref { name, count } => {
                    body.push_str(&format!(
                        "\n\tparams = {{}};\n\tfor (int i = {index}; i < {end}; i++) {{\n\t\tparams.push_back(pattern_params[i]);\n\t}};\n    for(int i = 0; i < {count}; i++) {{\n",
                        end = index + count
                    ));
                    body.push_str(&gate(name, 2, "i"));
                    body.push_str("    }\n");
                    index += count;
                }
            }
        }
        body.push_str("}\n\n");
    }
    head + &body
}

fn sequence(c: &Circuit) -> String {
    let mut out = String::new();
    let mut at = 0u64;
    for e in &c.sequence {
        match e {
            Element::Gate(g) => {
                out.push_str(&format!("\tparams = get_gate_params(compressed, {at});\n"));
                out.push_str(&gate(g, 1, "0"));
                out.push('\n');
                at += 1;
            }
            Element::Ref { name, count } => match c.patterns.get(name) {
                Some(p) => {
                    let gates = p.total * count;
                    out.push_str(&format!(
                        "    for(int i = {at}; i < {end}; i+={total}) {{\n        params = get_gate_params(compressed, i, {total});\n        {f}(qureg, params);\n    }}\n\n",
                        end = at + gates,
                        total = p.total,
                        f = pattern_fn(name)
                    ));
                    at += gates;
                }
                None if *count > 1 => {
                    out.push_str(&format!(
                        "\tparams = get_repeats_params(get_gate_params(compressed, {at}, {count}), {count});\n    for(int i = 0; i < {count}; i++) {{\n"
                    ));
                    out.push_str(&gate(name, 2, "i"));
                    out.push_str("    }\n\n");
                    at += count;
                }
                None => {
                    out.push_str(&format!("\tparams = get_gate_params(compressed, {at});\n"));
                    out.push_str(&gate(name, 1, "0"));
                    at += 1;
                }
            },
        }
    }
    out
}

fn cpp_string(s: &str) -> String {
    s.replace('\\', "\\\\").replace('"', "\\\"")
}

/// 生成完整的 C++ 程序。程序从 `job_dir/params.json` 读参数，把结果写到 `job_dir/result.json`。
pub fn generate(c: &Circuit, job_dir: &str, job_id: &str) -> String {
    let n = c.num_qubits;
    format!(
        r#"/** @file
* 由 JQuantum 从 Qiskit 电路生成的 QuEST 模拟程序
*/

#include "quest/include/quest.h"
#include <cmath>
#include "quest/include/jquantum.h"
#include <fstream>
#include <iostream>

{patterns}
int main() {{
    string job_dir = "{dir}";
    int num_qubits = {n};
    int shots = {shots};
    string jobId = "{id}";
    ifstream f(job_dir + "/params.json");
    json compressed;
    f >> compressed;
    Params params;

    initQuESTEnv();
    QuESTEnv env = getQuESTEnv();

    // {n} 量子比特系统
    Qureg qureg = createQureg(num_qubits);
    initZeroState(qureg);

{sequence}
    if (env.rank == 0) {{
        string jsonResult = exportToJson(qureg, num_qubits, jobId, shots);
        ofstream outFile(job_dir + "/result.json");
        outFile << jsonResult;
        outFile.close();
        cout << "success" << endl;
    }}

    destroyQureg(qureg);
    finalizeQuESTEnv();
    return 0;
}}
"#,
        patterns = patterns(c),
        dir = cpp_string(job_dir),
        id = cpp_string(job_id),
        shots = c.shots,
        sequence = sequence(c),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_gate_template_is_complete() {
        for (name, _, lines) in GATES {
            let code = gate(name, 0, "0");
            assert!(
                !code.contains("{p}") && !code.contains("param_prefix"),
                "{name}: {code}"
            );
            for l in *lines {
                assert_eq!(l.matches('(').count(), l.matches(')').count(), "{name}");
                assert_eq!(l.matches('{').count(), l.matches('}').count(), "{name}");
            }
        }
    }

    #[test]
    fn generates_patterns_and_sequence() {
        let c = Circuit::parse(
            br#"{"shots": 10, "num_qubits": 2,
                 "patterns": {"A": {"content": ["h", {"ref": "cx", "count": 2}], "total": 3},
                              "B": {"content": ["x"], "total": 1}},
                 "sequence": ["h", {"ref": "A", "count": 2}, {"ref": "B"}, {"ref": "rz", "count": 3}]}"#,
        )
        .unwrap();
        let code = generate(&c, "/data/7/job", "job");
        assert!(code.contains("void pattern_A(Qureg& qureg, const Params& pattern_params);"));
        assert!(code.contains("for(int i = 1; i < 7; i+=3)"), "{code}");
        assert!(code.contains("pattern_B(qureg, params);"));
        assert!(code.contains("get_repeats_params(get_gate_params(compressed, 8, 3), 3)"));
        // B 的参数从 0 开始，而不是接着 A 的下标。
        let b = &code[code
            .find("void pattern_B(Qureg& qureg, const Params& pattern_params) {")
            .unwrap()..];
        assert!(b.contains("pattern_params[0]"));
        assert!(code.contains(r#"string job_dir = "/data/7/job";"#));
    }
}

#[cfg(test)]
mod emit {
    /// 手动检查用：`cargo test -p jquantum-core emit_sample -- --ignored --nocapture > code.cpp`
    #[test]
    #[ignore]
    fn emit_sample() {
        let gates: Vec<String> = super::GATES.iter().map(|(g, _, _)| format!("\"{g}\"")).collect();
        let json = format!(
            r#"{{"num_qubits": 3, "patterns": {{"A": {{"content": ["h", {{"ref": "cx", "count": 2}}], "total": 3}}}},
                "sequence": [{}, {{"ref": "A", "count": 2}}, {{"ref": "rz", "count": 3}}]}}"#,
            gates.join(", ")
        );
        let c = crate::Circuit::parse(json.as_bytes()).unwrap();
        print!("{}", super::generate(&c, "/tmp/job", "job"));
    }
}
