#[test]
fn tuple_condition_binding_has_one_actionable_hint() {
    let src = "_pair() (int,int):\n (1,2)\nmain() int:\n if a, b = _pair():\n  return a + b\n 0\n";
    let json = crate::common::check_src_json(src, qq::check::CheckOpts::default());
    assert!(json.contains("\"code\":\"E010\""), "missing E010: {json}");
    assert_eq!(
        json.matches("\"code\":\"E010\"").count(),
        1,
        "repeated parser diagnostics: {json}"
    );
    assert!(
        !json.contains("\"code\":\"E012\""),
        "top-level recovery cascade: {json}"
    );
}
