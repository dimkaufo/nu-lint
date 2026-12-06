use super::RULE;

#[test]
fn detect_let_bound_lines() {
    RULE.assert_detects("let files = ^git ls-files | lines");
}

#[test]
fn detect_let_bound_lines_then_where() {
    RULE.assert_detects("let n = ^docker ps -q | lines | where $it != '' | length");
}

#[test]
fn detect_condition_streaming() {
    RULE.assert_detects("if (^git branch --list | lines | is-empty) { print none }");
}

#[test]
fn detect_for_over_lines() {
    RULE.assert_detects("for l in (^tar -tf a.tar | lines) { print $l }");
}

#[test]
fn detect_piped_to_ignore() {
    RULE.assert_detects("^docker network create net | ignore");
}

#[test]
fn detect_piped_to_ignore_mid_block() {
    RULE.assert_detects(
        r#"
        ^docker stop hub | ignore
        print done
    "#,
    );
}

#[test]
fn detect_external_to_external_tail() {
    RULE.assert_detects("let x = ^curl -fsSL https://example.com/i.sh | ^sh");
}

#[test]
fn detect_external_pipe_into_complete() {
    RULE.assert_detects("let r = (^curl -fsSL https://example.com/i.sh | ^sh | complete)");
}

#[test]
fn detect_external_pipe_def_tail() {
    RULE.assert_detects("def main [] { ^git show HEAD:a.go | ^gofmt }");
}

#[test]
fn detect_external_pipe_do_statement() {
    RULE.assert_detects(
        r#"
        do { ^tar -cf - . | ^ssh host 'tar -xf -' }
        print done
    "#,
    );
}

#[test]
fn detect_if_value_streams() {
    RULE.assert_detects("let files = if true { ^git ls-files | lines } else { [] }");
}

#[test]
fn detect_str_join_streams() {
    RULE.assert_detects("let x = ^git log --format=%s | str join ','");
}

#[test]
fn detect_def_tail_streamed_by_caller() {
    RULE.assert_detects(
        r#"
        def branches [] { ^git branch --format '%(refname)' }
        let names = branches | lines
    "#,
    );
}

#[test]
fn detect_def_tail_streaming() {
    RULE.assert_detects(
        r#"
        def names [] { ^git ls-files | lines }
        names
    "#,
    );
}

#[test]
fn detect_subexpression_piped_to_ignore() {
    RULE.assert_detects(
        r#"
        (
            ^docker run --rm img atlas migrate apply
        ) | ignore
        print done
    "#,
    );
}

#[test]
fn detect_do_body_streamed() {
    RULE.assert_detects("let files = do { cd src; ^find . -type f } | lines");
}

#[test]
fn detect_with_env_body_ignored() {
    RULE.assert_detects("with-env {A: 1} { ^sh install.sh } | ignore");
}

#[test]
fn detect_count() {
    RULE.assert_count(
        r#"
        let a = ^git ls-files | lines
        ^docker stop hub | ignore
        let b = ^git ls-files | str trim
    "#,
        2,
    );
}
