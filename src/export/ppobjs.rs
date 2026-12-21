//! pp.txt（对象池条目 dump）+ objs.txt（用户类实例递归 dump）。
//! 描述逻辑对齐参考实现 describe_obj / _field_val / _instance_block；
//! 输出全部直接写入预分配缓冲（sink 式），field 递归不克隆字符串、不建临时 Vec。

use crate::analyzer::Analyzer;
use crate::engine::snapshot::{PoolEntry, PoolKind};
use crate::engine::snapshot::FieldVal;
use crate::export::hex_py;
use std::fmt::Write as _;
use std::path::Path;

#[inline]
fn t(name: &str, since: &mut std::time::Instant) {
    if std::env::var("DART_AOT_TIMINGS").is_ok() {
        let now = std::time::Instant::now();
        eprintln!("[timing] {name}: {:?}", now.duration_since(*since));
        *since = now;
    }
}

/// 池条目偏移：`0x10 + i * 8`（前 16 字节是 ObjectPool 对象头，槽间距 8 字节）。
///
/// 槽间距是「带 tag 的 x64 池指针试 `off` 与 `off+1` 不会双双命中」这条推理的前提，
/// 改它要同时看 `decompiler::pool_value`。
pub fn pp_offset(i: usize) -> u64 {
    0x10 + i as u64 * 8
}

/// 把一个池条目的描述写进 `w`，返回它的种类（`obj` / `imm` / `stub`）。
///
/// `write_pp`（产物 `text/pp.txt`）与 `dae pp`（查询命令）共用这一处，免得两边的描述
/// 格式各自漂移——产物是给人对照反编译输出里的 `/* pp+0x… */` 注释用的，查询结果必须
/// 能对上同一份文本，否则「在 pp.txt 里看到的」与「查出来的」会变成两套东西。
///
/// 写成 sink 式（写进调用方缓冲、只返回种类）而不是返回 `String`，是为了不给导出路径
/// 每个条目多加一次分配：Reqable.app 有 122 064 个池条目。与本文件其余部分同口径。
pub fn pp_describe(analyzer: &Analyzer, w: &mut String, ent: &PoolEntry) -> &'static str {
    if ent.typ == PoolKind::Obj {
        describe_into(analyzer, w, ent.value.unwrap_or(0) as u64, 0);
        "obj"
    } else if ent.typ == PoolKind::Imm {
        let _ = write!(w, "{}", hex_py(ent.value.unwrap_or(0)));
        "imm"
    } else {
        w.push_str("Stub");
        "stub"
    }
}

/// `objs.txt` / `dae objs` 的候选实例：`instance_fields` 里 cid 达到阈值的那些。
///
/// 阈值 = profile 的 `tagging.num_predefined_cids`（用户类 cid 从这里开始）。
/// 不写死：3.14.0 在 cid 28 插入 `LocalVarDescriptor` 后预定义类数 176→177，
/// 写死 176 会把 `Never`(cid 176) 当成用户类实例去 dump。
pub fn obj_candidates(analyzer: &Analyzer) -> Vec<u64> {
    let imin = analyzer.profile.tagging.num_predefined_cids;
    analyzer
        .iso
        .instance_fields
        .iter()
        .filter(|(_, (cid, _))| *cid >= imin)
        .map(|(r, _)| *r)
        .collect()
}

/// 返回 (pp 条目数, objs 实例数)
pub fn write(analyzer: &Analyzer, out_dir: &Path) -> Result<(usize, usize), String> {
    let mut since = std::time::Instant::now();
    let n_pp = write_pp(analyzer, out_dir)?;
    t("pp", &mut since);
    let n_objs = write_objs(analyzer, out_dir)?;
    t("objs", &mut since);
    Ok((n_pp, n_objs))
}

fn write_pp(analyzer: &Analyzer, out_dir: &Path) -> Result<usize, String> {
    let Some(entries) = analyzer.iso.objectpool_entries.as_ref() else {
        return Ok(0); // 无 ObjectPool 条目（参考实现同样静默跳过）
    };

    // 分块并行生成，顺序 concat（输出字节序不变）
    let n_threads = crate::analyzer::n_threads();
    let n = entries.len();
    let chunk = n.div_ceil(n_threads).max(1);
    let mut ranges: Vec<(usize, usize)> = Vec::new();
    let mut b = 0usize;
    while b < n {
        let e = (b + chunk).min(n);
        ranges.push((b, e));
        b = e;
    }
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::scope(|scope| {
        for (pi, &(b, e)) in ranges.iter().enumerate() {
            let tx = tx.clone();
            scope.spawn(move || {
                let mut of = String::with_capacity((e - b) * 48);
                for (k, ent) in entries[b..e].iter().enumerate() {
                    let off = pp_offset(b + k);
                    let _ = write!(of, "[pp+{off:#x}] ");
                    // 描述文本与 `dae pp` 同源（见 pp_describe）
                    pp_describe(analyzer, &mut of, ent);
                    of.push('\n');
                }
                let _ = tx.send((pi, of));
            });
        }
        drop(tx);
    });
    let mut parts: Vec<Option<String>> = (0..ranges.len()).map(|_| None).collect();
    for (pi, s) in rx {
        parts[pi] = Some(s);
    }
    let mut of = String::with_capacity(n * 48);
    // 这一行曾是硬编码的 `0x10f000080`——从 Python 参考实现原样移植来的，而参考实现
    // 自己也是写死的。blutter 是**算**出来的（DartDumper.cpp：
    // `raw_addr - app.heap_base()`，即 ObjectPool 对象在 image 里的地址减堆基址），
    // 它有完整的对象图 walker；dae 解析的是快照流，既不重建 image 布局也没有 heap_base
    // （r2 脚本里 heap_base 一直是 0x0 占位）。
    // 实测这个常量对 macOS Reqable.app、安卓飞书、安卓微博三个不同架构/不同指针模式的产物
    // 印出**同一个值**，说明它对其中至少两个是错的。既然算不出来，就不编：
    // 保留键名以维持与 blutter 的 pp.txt 行结构对齐，值如实写成 unavailable 并说明缘由。
    of.push_str(
        "pool heap offset: unavailable (dae parses the snapshot stream, not the loaded \
         image layout, so it has neither the pool's image address nor the heap base; \
         blutter derives this as pool_addr - heap_base)\n",
    );
    for part in parts.into_iter().flatten() {
        of.push_str(&part);
    }
    let path = out_dir.join("text").join("pp.txt");
    std::fs::write(&path, of).map_err(|e| format!("写 pp.txt 失败: {e}"))?;
    Ok(n)
}

fn write_objs(analyzer: &Analyzer, out_dir: &Path) -> Result<usize, String> {
    // 候选实例与 `dae objs` 同源（阈值口径见 obj_candidates）
    let cands: Vec<u64> = obj_candidates(analyzer);
    let n_threads = crate::analyzer::n_threads();
    let n = cands.len();
    let chunk = n.div_ceil(n_threads).max(1);
    let mut ranges: Vec<(usize, usize)> = Vec::new();
    let mut b = 0usize;
    while b < n {
        let e = (b + chunk).min(n);
        ranges.push((b, e));
        b = e;
    }
    let (tx, rx) = std::sync::mpsc::channel();
    let cands = &cands[..];
    std::thread::scope(|scope| {
        for (pi, &(b, e)) in ranges.iter().enumerate() {
            let tx = tx.clone();
            scope.spawn(move || {
                let mut of = String::with_capacity((e - b) * 96);
                let mut count = 0usize;
                for &ref_ in &cands[b..e] {
                    let cid = analyzer.iso.instance_fields.get(&ref_).unwrap().0;
                    let block = instance_block(analyzer, ref_, cid, 0);
                    if block.starts_with("Obj!") {
                        of.push_str(&block);
                        of.push_str("\n\n");
                        count += 1;
                    }
                }
                let _ = tx.send((pi, of, count));
            });
        }
        drop(tx);
    });
    let mut parts: Vec<Option<(String, usize)>> = (0..ranges.len()).map(|_| None).collect();
    for (pi, s, c) in rx {
        parts[pi] = Some((s, c));
    }
    let mut of = String::with_capacity(n * 96);
    let mut count = 0usize;
    for part in parts.into_iter().flatten() {
        of.push_str(&part.0);
        count += part.1;
    }
    let path = out_dir.join("text").join("objs.txt");
    std::fs::write(&path, of).map_err(|e| format!("写 objs.txt 失败: {e}"))?;
    Ok(count)
}

/// describe_obj（pp.txt 对象描述），贴近 blutter dumpInstance。直接写入 w。
///
/// 所有类别的判定都走 [`Analyzer::cids`]（由 profile 的 `class_id_names` 反查），
/// **不写死 cid 编号**：Dart 3.14.0 在 cid 28 插入 `LocalVarDescriptor` 后，
/// 其后每个预定义类都整体 +1，写死 93/94、89/90、60/61 会全部指到别的类。
pub fn describe_into(analyzer: &Analyzer, w: &mut String, ref_: u64, depth: usize) {
    let profile = analyzer.profile;
    let c = &analyzer.cids;
    let cid = analyzer.cid_of_obj(ref_);
    let name = analyzer.sref_str(ref_);
    if let Some(cid) = cid {
        if let (true, Some(text)) = (c.is_string(cid), name) {
            let _ = write!(w, "String: \"{}\"", text);
            return;
        }
        if c.is_array(cid) {
            if let Some((_ta, data)) = analyzer.iso.array_elements.get(&ref_) {
                let _ = write!(w, "List({}) [", data.len());
                for (j, e) in data.iter().enumerate() {
                    if j > 0 {
                        w.push_str(", ");
                    }
                    field_into_or_null(analyzer, w, "ref", *e as i64, 0);
                }
                w.push(']');
                return;
            }
            w.push_str("List");
            return;
        }
        if c.is_map(cid) {
            if let Some((_mc, data_ref, _used_ref)) = analyzer.iso.map_data.get(&ref_) {
                if let Some((_ta, data)) = analyzer.iso.array_elements.get(data_ref) {
                    let _ = write!(w, "Map({}) {{", data.len() / 2);
                    let mut j = 0usize;
                    let mut written = 0usize;
                    while j + 1 < data.len() {
                        if written > 0 {
                            w.push_str(", ");
                        }
                        field_into_or_null(analyzer, w, "ref", data[j] as i64, 0);
                        w.push_str(": ");
                        field_into_or_null(analyzer, w, "ref", data[j + 1] as i64, 0);
                        written += 1;
                        j += 2;
                    }
                    w.push('}');
                    return;
                }
            }
            w.push_str(if c.const_map == Some(cid) { "Map" } else { "Set" });
            return;
        }
        if c.library_prefix == Some(cid) {
            w.push_str("LibraryPrefix");
            return;
        }
        if c.type_args == Some(cid) {
            w.push_str("TypeArguments");
            return;
        }
        if c.type_ == Some(cid) {
            let _ = write!(w, "Type: {}", name.unwrap_or_default());
            return;
        }
        if c.type_param == Some(cid) {
            let _ = write!(w, "TypeParameter: {}", name.unwrap_or_default());
            return;
        }
        if cid == c.mint {
            let mv = if ref_ <= analyzer.num_base {
                analyzer.vm.mint_values.get(&ref_).copied()
            } else {
                analyzer.iso.mint_values.get(&ref_).copied()
            };
            match mv {
                Some(v) => w.push_str(&hex_py(v)),
                None => w.push_str("int"),
            }
            return;
        }
        if c.double == Some(cid) {
            w.push_str("double");
            return;
        }
        if c.closure == Some(cid) {
            w.push_str("Closure");
            return;
        }
        if cid == c.function {
            let _ = write!(w, "Function: {}", name.unwrap_or_default());
            return;
        }
        if c.code == Some(cid) {
            w.push_str("Stub");
            return;
        }
        if c.field == Some(cid) {
            let _ = write!(w, "Field: {}", name.unwrap_or_default());
            return;
        }
        if c.subtype_cache == Some(cid) {
            w.push_str("SubtypeTestCache");
            return;
        }
        if c.record == Some(cid) {
            w.push_str("Record");
            return;
        }
        if cid >= c.predef {
            w.push_str(&instance_block(analyzer, ref_, cid, depth));
            return;
        }
        if let Some(n) = profile.class_id_names.get(&cid.to_string()) {
            w.push_str(n);
            return;
        }
        w.push('?');
        return;
    }
    let _ = write!(w, "Obj!{}", name.unwrap_or("?"));
}

/// field_into + python 语义 `[0] or "Null"`：空输出补 "Null"（describe/递归 list/map 元素处）
fn field_into_or_null(analyzer: &Analyzer, w: &mut String, kind: &str, v: i64, depth: usize) {
    let start = w.len();
    field_into(analyzer, w, kind, v, depth);
    if w.len() == start {
        w.push_str("Null");
    }
}

/// 值嵌套的深度上限：数组元素是**无界递归**（`List([List([…`）；正常产物 5 层足够，
/// 超过就写 `...` 收尾。这条是拿真机的坏快照试出来的——移动端产物解析失配时
/// ref 指向垃圾，数组自引用会让递归打穿线程栈（导出线程 2MB），进程直接 SIGABRT。
const MAX_FIELD_DEPTH: usize = 8;

/// _field_val 的 sink 版：文本写入 w，返回嵌套用户类 cid（无嵌套为 None）。
fn field_into(analyzer: &Analyzer, w: &mut String, kind: &str, v: i64, depth: usize) -> Option<i64> {
    if depth > MAX_FIELD_DEPTH {
        w.push_str("...");
        return None;
    }
    if kind == "unboxed" {
        let u = v as u64;
        if u <= 0x1000_0000_0000_0000 || u >= 0xFFFF_FFFF_FFFF_0000 {
            let _ = write!(w, "int({u:#x})");
        } else {
            let _ = write!(w, "double({})", fmt_double(f64::from_bits(u)));
        }
        return None;
    }
    let v = v as u64;
    let c = &analyzer.cids;
    let cid = analyzer.cid_of_obj(v);
    let s = analyzer.sref_str(v);
    if let Some(cid) = cid {
        if c.is_string(cid) {
            if let Some(s) = s {
                let _ = write!(w, "\"{s}\"");
                return None;
            }
            // 无字符串内容但 cid 是字符串类：走下方通用 ref 输出（参考实现即如此）
        }
        if c.is_array(cid) {
            if let Some((_ta, data)) = analyzer.iso.array_elements.get(&v) {
                let _ = write!(w, "List({}) [", data.len());
                for (j, e) in data.iter().enumerate() {
                    if j > 0 {
                        w.push_str(", ");
                    }
                    field_into_or_null(analyzer, w, "ref", *e as i64, depth + 1);
                }
                w.push(']');
                return None;
            }
            w.push_str("List");
            return None;
        }
        if cid == c.mint {
            let mv = if v <= analyzer.num_base {
                analyzer.vm.mint_values.get(&v).copied()
            } else {
                analyzer.iso.mint_values.get(&v).copied()
            };
            match mv {
                Some(mv) => w.push_str(&hex_py(mv)),
                None => w.push_str("int"),
            }
            return None;
        }
        if c.double == Some(cid) {
            w.push_str("double");
            return None;
        }
        if c.is_map(cid) {
            if let Some((_mc, data_ref, _used_ref)) = analyzer.iso.map_data.get(&v) {
                if let Some((_ta, data)) = analyzer.iso.array_elements.get(data_ref) {
                    let n = data.len() / 2;
                    let mut written = 0usize;
                    let _ = write!(w, "Map({n}) {{");
                    let mut j = 0usize;
                    while j + 1 < data.len() && j < n * 2 {
                        if written > 0 {
                            w.push_str(", ");
                        }
                        field_into_or_null(analyzer, w, "ref", data[j] as i64, depth + 1);
                        w.push_str(": ");
                        field_into_or_null(analyzer, w, "ref", data[j + 1] as i64, depth + 1);
                        written += 1;
                        j += 2;
                    }
                    if written == 0 {
                        // 修正开头 "Map(n) {" 为 "Map(0) { }"（对齐 python 的 pairs 空分支）
                        w.truncate(w.len() - format!("Map({n}) {{").len());
                        w.push_str("Map(0) { }");
                    } else {
                        w.push('}');
                    }
                    return None;
                }
            }
            w.push_str("Map");
            return None;
        }
        if cid >= c.predef {
            let _ = write!(
                w,
                "Obj!{}@{}",
                analyzer
                    .cname_by_cid
                    .get(&(cid as i64))
                    .map(|s| s.as_str())
                    .unwrap_or("?"),
                hex_noprefix(v as i64)
            );
            return Some(cid as i64);
        }
    }
    if let Some(s) = s {
        let _ = write!(w, "\"{s}\"");
        return None;
    }
    if v == 0 || v == 1 {
        return None; // null：不写任何内容，由调用方决定 "Null"/跳过
    }
    if v == 11 {
        w.push_str("false");
        return None;
    }
    if v == 12 {
        w.push_str("true");
        return None;
    }
    w.push_str(&hex_py(v as i64));
    None
}

/// _instance_block：super 链分区 + 递归嵌套的用户类实例 dump（返回完整块文本）。
pub fn instance_block(analyzer: &Analyzer, ref_: u64, cid: u64, depth: usize) -> String {
    let cname = analyzer
        .cname_by_cid
        .get(&(cid as i64))
        .cloned()
        .unwrap_or_else(|| "?".into());
    if depth > 5 {
        return format!("Obj!{cname}@{}", hex_noprefix(ref_ as i64));
    }
    let fields: Vec<&FieldVal> = analyzer
        .iso
        .instance_fields
        .get(&ref_)
        .map(|(_, vals)| vals.iter().collect())
        .unwrap_or_default();

    // 父类链：直接父类 → 祖类 → … → Instance
    let instance_cid = analyzer.cids.instance.unwrap_or(cid);
    let mut chain = vec![cid];
    let mut p = analyzer.parent_of.get(&(cid as i64)).copied().unwrap_or(0) as u64;
    let mut seen: std::collections::BTreeSet<u64> = chain.iter().copied().collect();
    while p != 0 && p != instance_cid && seen.insert(p) {
        chain.push(p);
        p = analyzer.parent_of.get(&(p as i64)).copied().unwrap_or(0) as u64;
    }
    // 从 topmost 祖先开始
    let emit: Vec<u64> = chain.iter().rev().copied().collect();
    let mut body: Vec<String> = Vec::new();
    let mut start_word: i64 = 1;
    for (idx, cc) in emit.iter().enumerate() {
        let end_word = analyzer.nfo_by_cid.get(&(*cc as i64)).copied().unwrap_or(0);
        let is_ancestor = idx != emit.len() - 1;
        let pad = if is_ancestor { "    " } else { "  " };
        let mut seg: Vec<String> = Vec::new();
        for f in &fields {
            let w = f.slot() + 1;
            if !(start_word <= w && w < end_word) {
                continue;
            }
            let off = w * 8;
            let (kind, v, _) = f.as_parts();
            let mut vs = String::new();
            let nested_cid = field_into(analyzer, &mut vs, kind, v, depth + 1);
            if vs.is_empty() {
                continue; // null
            }
            let h = hex_noprefix(off);
            if let Some(nc) = nested_cid {
                let inner =
                    instance_block(analyzer, v as u64, nc as u64, depth + 1).replace('\n', &format!("\n{pad}"));
                seg.push(format!("{pad}off_{h}_{inner}"));
            } else {
                seg.push(format!("{pad}off_{h}: {vs}"));
            }
        }
        if is_ancestor {
            if !seg.is_empty() {
                let anc = analyzer
                    .cname_by_cid
                    .get(&(*cc as i64))
                    .cloned()
                    .unwrap_or_else(|| "?".into());
                body.push(format!("  Super!{anc} : {{\n{}\n  }}", seg.join(",\n")));
            }
        } else {
            body.extend(seg);
        }
        start_word = end_word;
    }
    if body.is_empty() {
        return format!("Obj!{cname}@{}", hex_noprefix(ref_ as i64));
    }
    format!(
        "Obj!{cname}@{} : {{\n{}\n}}",
        hex_noprefix(ref_ as i64),
        body.join(",\n")
    )
}

fn hex_noprefix(v: i64) -> String {
    if v < 0 {
        format!("-{:x}", -v)
    } else {
        format!("{:x}", v)
    }
}

/// 贴近 Python float repr 的双精度格式化：整数值得带 .0，科学计数带符号与两位指数
fn fmt_double(f: f64) -> String {
    if !f.is_finite() {
        return if f.is_nan() {
            "nan".to_string()
        } else if f > 0.0 {
            "inf".to_string()
        } else {
            "-inf".to_string()
        };
    }
    if f == 0.0 {
        return "0.0".to_string();
    }
    let a = f.abs();
    if f.fract() == 0.0 && a < 1e16 {
        return format!("{f:.1}"); // Display 给 "1"，补 ".0"
    }
    if a >= 1e16 || a < 1e-4 {
        // python repr 的科学计数：尾数 + e±NN
        let s = format!("{f:e}");
        let (mant, exp) = match s.split_once('e') {
            Some(v) => v,
            None => (s.as_str(), "0"),
        };
        let e: i32 = exp.parse().unwrap_or(0);
        let mant = if e == 0 && !mant.contains('.') {
            format!("{mant}.0")
        } else {
            mant.to_string()
        };
        return format!("{mant}e{e:+03}");
    }
    format!("{f}")
}

// FieldVal 的便捷解包（slot/kind/value）
impl FieldVal {
    pub fn slot(&self) -> i64 {
        match self {
            FieldVal::Unboxed { slot, .. } | FieldVal::Ref { slot, .. } => *slot,
        }
    }
    pub fn as_parts(&self) -> (&'static str, i64, i64) {
        match self {
            FieldVal::Unboxed { v, slot } => ("unboxed", *v as i64, *slot),
            FieldVal::Ref { v, slot } => ("ref", *v as i64, *slot),
        }
    }
}