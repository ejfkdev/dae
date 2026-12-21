//! **Profile cid 一致性门禁**：内嵌的每一份 SDK Profile 里，
//! `alloc` 的各个 cid 字段必须与 `class_id_names` 里同名类的编号一致，
//! 而且 `SemanticCids`（`pp.txt` / `objs.txt` / `frida.js` 的类别判定所依赖的
//! 「语义角色 → cid」表）反查出来的结果必须与 profile 声明一致。
//!
//! 这类 bug 的代价：Dart 3.14.0 在 `class_id.h` 的 cid 28 插入 `LocalVarDescriptor`，
//! 其后每个预定义类都整体 +1（Mint 61→62、Double 62→63、OneByteString 93→94、
//! TypedData 起点 113→114、预定义类总数 176→177）。如果解析代码里还留着写死的
//! 93/94、89/90、60/61 或 176，**解析照样成功、门禁照样全绿**，但 `pp.txt` 的每个
//! 标签都指到别的类（`TypeArguments` 印成 `Type:`、`Mint` 印成类名），是静默编造。
//!
//! 这里用内嵌的 profile 做判据，不依赖被 gitignore 的本地语料——任何克隆里都跑。

use dae::analyzer::SemanticCids;
use dae::profile::{parse_sdk, SdkProfile, SDK_PROFILES};

/// `alloc` 字段 → `class_id_names` 里对应的标准名。
const ALLOC_NAMES: &[(&str, &str)] = &[
    ("mint_cid", "Mint"),
    ("code_cid", "Code"),
    ("class_cid", "Class"),
    ("function_cid", "Function"),
    ("library_cid", "Library"),
    ("instance_cid", "Instance"),
    ("string_cid", "String"),
    ("one_byte_string_cid", "OneByteString"),
    ("two_byte_string_cid", "TwoByteString"),
    ("typed_data_first", "TypedDataInt8"),
];

/// 核心判据：一份 profile 的 alloc cid 是否与 `class_id_names` 一致。
/// 返回违反列表（空 = 通过）。抽成函数是为了负测能拿同一份判据去撞坏数据。
fn alloc_name_violations(p: &SdkProfile) -> Vec<String> {
    let mut bad = Vec::new();
    let get = |name: &str| p.class_id_names.iter().find(|(_, v)| v.as_str() == name);
    for (field, want) in ALLOC_NAMES {
        let cid = match *field {
            "mint_cid" => p.alloc.mint_cid,
            "code_cid" => p.alloc.code_cid,
            "class_cid" => p.alloc.class_cid,
            "function_cid" => p.alloc.function_cid,
            "library_cid" => p.alloc.library_cid,
            "instance_cid" => p.alloc.instance_cid,
            "string_cid" => p.alloc.string_cid,
            "one_byte_string_cid" => p.alloc.one_byte_string_cid,
            "two_byte_string_cid" => p.alloc.two_byte_string_cid,
            "typed_data_first" => p.alloc.typed_data_first,
            _ => unreachable!(),
        };
        match get(want) {
            Some((k, _)) if k == &cid.to_string() => {}
            other => bad.push(format!(
                "alloc.{field}={cid} 但 class_id_names 里 {want} 是 {other:?}"
            )),
        }
    }
    // `num_predefined_cids` 与 `instance_min` 是同一个边界：用户类 cid 从它开始
    if p.alloc.instance_min != p.tagging.num_predefined_cids {
        bad.push(format!(
            "alloc.instance_min={} ≠ tagging.num_predefined_cids={}",
            p.alloc.instance_min, p.tagging.num_predefined_cids
        ));
    }
    bad
}

/// 每个内嵌 profile 的 alloc cid 必须能在 `class_id_names` 里查到同名类。
#[test]
fn alloc_cids_agree_with_class_names() {
    let mut bad: Vec<String> = Vec::new();
    for (abi, json) in SDK_PROFILES {
        let p = parse_sdk(json).unwrap_or_else(|e| panic!("{abi}: profile 解析失败: {e}"));
        for v in alloc_name_violations(&p) {
            bad.push(format!("{abi}: {v}"));
        }
    }
    assert!(bad.is_empty(), "profile cid 与类名不一致:\n{}", bad.join("\n"));
}

/// `SemanticCids` 反查出来的语义角色必须与 profile 的 alloc 字段一致。
/// 它是 `ppobjs.rs` 的类别判定（String / List / Map / Mint / Double / …）的唯一来源；
/// 一旦 profile 的 `class_id_names` 与 `alloc` 脱节，或反查逻辑写错，这里就会失败。
#[test]
fn semantic_cids_match_profile_alloc() {
    for (abi, json) in SDK_PROFILES {
        let p = parse_sdk(json).unwrap();
        let c = SemanticCids::from_profile(&p);
        assert_eq!(c.mint, p.alloc.mint_cid, "{abi}: SemanticCids.mint");
        assert_eq!(c.function, p.alloc.function_cid, "{abi}: SemanticCids.function");
        assert_eq!(c.predef, p.tagging.num_predefined_cids, "{abi}: SemanticCids.predef");
        assert_eq!(c.code, Some(p.alloc.code_cid), "{abi}: SemanticCids.code");
        assert_eq!(c.instance, Some(p.alloc.instance_cid), "{abi}: SemanticCids.instance");
        // 能按名字反查到、且 `is_string` 认的正是三类字符串 cid
        for sc in [p.alloc.string_cid, p.alloc.one_byte_string_cid, p.alloc.two_byte_string_cid] {
            assert!(
                c.is_string(sc),
                "{abi}: String 类 cid {sc} 没被 SemanticCids::is_string 认出"
            );
        }
        // 数组/映射类必须与 profile 的布局里 `array_elements` / `map_data` 的 emit 对得上
        for (cid, lay) in &p.cluster_layouts {
            let has_store = |store: &str| {
                let st = [lay.pre(), lay.post()];
                st.iter().any(|steps| {
                    steps.iter().any(|s2| {
                        matches!(s2, dae::profile::Step::Emit { store: s, .. } if s == store)
                    })
                })
            };
            let cid_n = cid.parse::<u64>().ok();
            if has_store("array_elements") {
                assert!(
                    cid_n.is_some_and(|c0| c.is_array(c0)),
                    "{abi}: cid {cid} 有 array_elements emit 但没被 SemanticCids::is_array 认出"
                );
            }
            if has_store("map_data") {
                assert!(
                    cid_n.is_some_and(|c0| c.is_map(c0)),
                    "{abi}: cid {cid} 有 map_data emit 但没被 SemanticCids::is_map 认出"
                );
            }
        }
    }
}

/// 3.14.0 在 cid 28 插入了 `LocalVarDescriptor`：这是 3.14.0 与 3.14.0-95.1.beta
/// 唯一的结构差异，也是「3.14.0 正式版快照用 beta profile 必然漂移」的根因。
/// 把两个版本按同一份 `class_id_names` 对照钉死，防止哪天内嵌 profile 被替换或重生成走样。
#[test]
fn dart_3_14_0_inserted_local_var_descriptor_at_28() {
    let find = |abi: &str| {
        SDK_PROFILES
            .iter()
            .find(|(a, _)| *a == abi)
            .map(|(_, j)| parse_sdk(j).unwrap())
            .unwrap_or_else(|| panic!("未注册 {abi}"))
    };
    let stable = find("dart/3.14.0");
    let beta = find("dart/3.14.0-95.1.beta");

    // 3.14.0：27=LocalVarDescriptors, 28=LocalVarDescriptor, 29=ExceptionHandlers
    assert_eq!(stable.class_id_names.get("27").map(String::as_str), Some("LocalVarDescriptors"));
    assert_eq!(stable.class_id_names.get("28").map(String::as_str), Some("LocalVarDescriptor"));
    assert_eq!(stable.class_id_names.get("29").map(String::as_str), Some("ExceptionHandlers"));
    // beta 没有 LocalVarDescriptor，28 仍是 ExceptionHandlers
    assert_eq!(beta.class_id_names.get("28").map(String::as_str), Some("ExceptionHandlers"));
    assert_eq!(beta.class_id_names.get("29").map(String::as_str), Some("Context"));

    // 整体 +1 的三处典型锚点（写死编号会在这里露馅）
    assert_eq!(stable.alloc.mint_cid, beta.alloc.mint_cid + 1);
    assert_eq!(stable.alloc.one_byte_string_cid, beta.alloc.one_byte_string_cid + 1);
    assert_eq!(stable.alloc.typed_data_first, beta.alloc.typed_data_first + 1);
    assert_eq!(stable.tagging.num_predefined_cids, beta.tagging.num_predefined_cids + 1);

    // 3.14.0 的两份变体（w64 / w32-compressed）必须注册进内嵌表
    let abis: Vec<&str> = SDK_PROFILES.iter().map(|(a, _)| *a).collect();
    assert_eq!(abis.iter().filter(|a| **a == "dart/3.14.0").count(), 2, "w64 + w32 两变体都应内嵌");
    // 且其中一份是 compressed（word_size=4），用于移动端产物选型
    let comp = SDK_PROFILES
        .iter()
        .filter(|(a, _)| *a == "dart/3.14.0")
        .map(|(_, j)| parse_sdk(j).unwrap())
        .find(|p| p.compressed_pointers)
        .expect("缺少 3.14.0 的压缩指针变体");
    assert_eq!(comp.word_size, 4);
}

/// 负测：破坏 profile 的 `class_id_names` 必须被上面那条判据抓出来。
/// 门禁若不会因错数据失败就是假门禁——这里直接拿同一份判据去撞坏数据。
#[test]
fn corrupted_class_names_are_detected() {
    let (abi, json) = SDK_PROFILES
        .iter()
        .find(|(a, _)| *a == "dart/3.14.0")
        .expect("3.14.0 profile 未注册");
    let good = parse_sdk(json).unwrap();
    // 把 Mint 的名字改成 NotMint → alloc.mint_cid 就对不上名字了
    let bad_json = json.replace(
        &format!("\"{}\": \"Mint\"", good.alloc.mint_cid),
        &format!("\"{}\": \"NotMint\"", good.alloc.mint_cid),
    );
    assert_ne!(bad_json, *json, "负测构造失败：没能在 JSON 里改到 Mint 名");
    let bad = parse_sdk(&bad_json).unwrap();
    let v = alloc_name_violations(&bad);
    assert!(
        v.iter().any(|m| m.contains("Mint")),
        "负测：改名后的 profile 仍通过判据——门禁是假的（{abi}）: {v:?}"
    );
    // 而且反向验证：好的 profile 判据必须是空
    assert!(alloc_name_violations(&good).is_empty(), "正样本反而没过判据");
}
