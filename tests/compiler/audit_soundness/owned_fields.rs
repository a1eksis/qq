use super::*;

#[test]
fn owning_field_views_and_indexed_self_stores_reject() {
    let dir = TempDir::new("owned_fields_bad");
    rejects_any(&dir, "req_method_return", include_str!("../../cases/owned_fields/req_method_return.qq"), &["E122"]);
    rejects_any(&dir, "dir_raw_close", include_str!("../../cases/owned_fields/dir_raw_close.qq"), &["E130"]);
    rejects_any(&dir, "dir_raw_scope", include_str!("../../cases/owned_fields/dir_raw_scope.qq"), &["E130"]);
    rejects_any(&dir, "lines_raw_close", include_str!("../../cases/owned_fields/lines_raw_close.qq"), &["E130"]);
    rejects_any(&dir, "lines_raw_scope", include_str!("../../cases/owned_fields/lines_raw_scope.qq"), &["E130"]);
    rejects_any(&dir, "req_method_close", include_str!("../../cases/owned_fields/req_method_close.qq"), &["E130"]);
    rejects_any(&dir, "req_method_scope", include_str!("../../cases/owned_fields/req_method_scope.qq"), &["E130"]);
    rejects_any(&dir, "req_path_close", include_str!("../../cases/owned_fields/req_path_close.qq"), &["E130"]);
    rejects_any(&dir, "req_path_scope", include_str!("../../cases/owned_fields/req_path_scope.qq"), &["E130"]);
}

#[test]
fn owning_field_views_preserve_live_and_external_borrows() {
    let dir = TempDir::new("owned_fields_ok");
    accepts(&dir, "valid_external", include_str!("../../cases/owned_fields/valid_external.qq"));
    accepts(&dir, "valid_req_copy", include_str!("../../cases/owned_fields/valid_req_copy.qq"));
    accepts(&dir, "valid_req_live", include_str!("../../cases/owned_fields/valid_req_live.qq"));
}
