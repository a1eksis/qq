(comment) @comment
(string) @string
(raw_string) @string
(character) @character
(format_string) @string
(integer) @number
(float) @number.float
(boolean) @constant.builtin
(none) @constant.builtin

[
  "import"
  "pub"
  "pkg"
  "fn"
  "struct"
  "packed"
  "enum"
  "iface"
  "type"
  "const"
  "mut"
  "extern"
  "test"
  "uses"
  "req"
  "ens"
  "inv"
  "trust"
  "arena"
  "use"
  "with"
  "defer"
  "move"
] @keyword

(local_declaration keyword: "let" @keyword)

[
  "if"
  "elif"
  "else"
  "for"
  "in"
  "while"
  "match"
] @keyword.control

(return_statement keyword: "return") @keyword.control
(fail_statement keyword: "fail") @keyword.control
(break_statement keyword: "break") @keyword.control
(continue_statement keyword: "continue") @keyword.control

(function_declaration name: (identifier) @function)
(method_signature name: (identifier) @function.method)
(parameter name: (identifier) @variable.parameter)
(field_declaration name: (identifier) @property)
(named_type name: (identifier) @type)
(cast_named_type name: (identifier) @type)
(type_parameters (identifier) @type.parameter)
(type_arguments (named_type name: (identifier) @type))
(cast_type_arguments (named_type name: (identifier) @type))
(variant name: (identifier) @constant)
(variant_expression (identifier) @constant)
(member_expression member: (identifier) @property)
(call_expression function: [
  (identifier) @function.call
  (member_expression member: (identifier) @function.call)
  (generic_expression [
    (identifier) @function.call
    (member_expression member: (identifier) @function.call)
  ])
  (parenthesized_expression [
    (identifier) @function.call
    (member_expression member: (identifier) @function.call)
  ])
])
(effect) @attribute

[
  "+"
  "-"
  "*"
  "/"
  "%"
  "=="
  "!="
  "<"
  ">"
  "<="
  ">="
  "&&"
  "||"
  "??"
  "!"
  "~"
  "&"
  "|"
  "^"
  "<<"
  ">>"
  "as"
  "else"
] @operator
