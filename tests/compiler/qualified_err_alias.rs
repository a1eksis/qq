use crate::common::compile_mods_opts;

#[test]
fn qualified_error_aliases_resolve_through_imports_and_subtraction() {
    let err_mod = "type FeedErr = bad_feed\nhelper() int!FeedErr:\n fail bad_feed\n";
    let main = "import err_mod as feed\ntype Via = feed.FeedErr\ntype Combined = Via | local_err\nfrom_upstream() int!feed.FeedErr:\n feed.helper()?\nfrom_chain() int!Combined:\n feed.helper()?\nlocal_only() int!Combined - feed.FeedErr:\n fail local_err\n";
    let checked = compile_mods_opts(
        &[("main", main), ("err_mod", err_mod)],
        qq::check::CheckOpts::default(),
        false,
        false,
    );
    assert!(checked.is_ok(), "qualified alias fixture failed");
    let excluded = "import err_mod as feed\ntype Combined = feed.FeedErr | local_err\nexcluded() int!Combined - feed.FeedErr:\n feed.helper()?\n";
    let rejected = match compile_mods_opts(
        &[("err_mod", err_mod), ("main", excluded)],
        qq::check::CheckOpts::default(),
        false,
        false,
    ) {
        Ok(_) => panic!("qualified subtraction should exclude bad_feed and report E104"),
        Err(err) => err,
    };
    assert!(rejected.contains("E104"), "wrong diagnostic: {rejected}");
}

#[test]
fn qualified_error_alias_failures_report_at_declaration() {
    let err_mod = "type FeedErr = bad_feed\ntype _Hidden = hidden_err\n";
    let cases = [
        ("unknown module", "bad() int!other.FeedErr:\n 0\n", "E108"),
        ("missing alias", "type Via = feed.NoSuch\n", "E108"),
        ("repeated missing alias", "type Via = feed.NoSuch | feed.NoSuch\n", "E108"),
        ("private alias", "type Via = feed._Hidden\n", "E113"),
        ("bad subtraction", "bad() int!local_err - feed.NoSuch:\n fail local_err\n", "E108"),
        ("qualified alias payload suffix", "bad() int!feed.FeedErr(uint): 0\n", "E010"),
    ];
    for (label, body, code) in cases {
        let main = format!("import err_mod as feed\n{body}");
        let err = match compile_mods_opts(
            &[("main", &main), ("err_mod", err_mod)],
            qq::check::CheckOpts::default(),
            false,
            false,
        ) {
            Ok(_) => panic!("{label} should fail"),
            Err(err) => err,
        };
        assert_eq!(err.matches(code).count(), 1, "{label} emitted duplicate or wrong diagnostics: {err}");
    }
}

#[test]
fn cyclic_aliases_report_missing_terms_in_declaration_order() {
    let err_mod = "type FeedErr = bad_feed\n";
    let main = "import err_mod as feed\ntype A = feed.NoA | B\ntype B = feed.NoB | A\n";
    let err = match compile_mods_opts(
        &[("main", main), ("err_mod", err_mod)],
        qq::check::CheckOpts::default(),
        false,
        false,
    ) {
        Ok(_) => panic!("cyclic error aliases and missing members should fail"),
        Err(err) => err,
    };
    assert_eq!(err.matches("E108").count(), 2, "missing alias diagnostics: {err}");
    assert_eq!(err.matches("E117").count(), 2, "cycle diagnostics: {err}");
    assert!(err.find("NoA").unwrap() < err.find("NoB").unwrap(), "missing aliases are out of declaration order: {err}");
}

#[test]
fn ambiguous_imported_error_alias_reports_e118() {
    let left = "type Shared = left_err\n";
    let right = "type Shared = right_err\n";
    let main = "import left.*\nimport right.*\ntype Via = Shared\n";
    let err = match compile_mods_opts(
        &[("main", main), ("left", left), ("right", right)],
        qq::check::CheckOpts::default(),
        false,
        false,
    ) {
        Ok(_) => panic!("ambiguous error alias should report E118"),
        Err(err) => err,
    };
    assert!(err.contains("E118"), "wrong diagnostic: {err}");
}

#[test]
fn generic_qualified_alias_error_is_reported_once() {
    let err_mod = "type FeedErr = bad_feed\n";
    let main = "import err_mod as feed\nbad<T>(x T) int!feed.NoSuch|feed.NoSuch: 0\nmain():\n _=bad(1)\n _=bad(true)\n";
    let err = match compile_mods_opts(
        &[("main", main), ("err_mod", err_mod)],
        qq::check::CheckOpts::default(),
        false,
        false,
    ) {
        Ok(_) => panic!("missing generic alias should fail"),
        Err(err) => err,
    };
    assert_eq!(err.matches("E108").count(), 1, "duplicate or missing diagnostic: {err}");
}

#[test]
fn generic_method_qualified_alias_error_is_reported_once() {
    let err_mod = "type FeedErr = bad_feed\n";
    let main = "import err_mod as feed\nstruct Box: value int\nBox.bad<T>(x T) int!feed.NoSuch: 0\nmain():\n b=Box{value=0}\n _=b.bad(1)\n _=b.bad(true)\n";
    let err = match compile_mods_opts(
        &[("main", main), ("err_mod", err_mod)],
        qq::check::CheckOpts::default(),
        false,
        false,
    ) {
        Ok(_) => panic!("missing generic method alias should fail"),
        Err(err) => err,
    };
    assert_eq!(err.matches("E108").count(), 1, "duplicate or missing diagnostic: {err}");
}
