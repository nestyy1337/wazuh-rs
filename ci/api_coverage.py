"""Check Rust method routes and named offline test calls against the manifest."""

import re

from tree_sitter import Language, Parser
import tree_sitter_rust

PARSER = Parser(Language(tree_sitter_rust.language()))
ACCESSORS = {
    "agents": "Agents", "inventory": "Inventory", "fim": "Fim", "sca": "Sca",
    "response": "ActiveResponse", "detection": "Detection", "health": "Health",
    "configuration": "Configuration", "content": "ContentFiles", "upgrades": "Upgrades",
    "tasks": "Tasks", "security": "Security", "manager": "ManagerClient", "manager_auth": "ManagerClient",
    "indexer": "IndexerClient",
    "rootcheck": "Rootcheck", "mitre": "Mitre",
}
# Login happens inside other calls, so its evidence is the kind of credentials used.
LOGINS = {"ManagerClient.login": "ManagerAuth::credentials(", "ManagerClient.login_as": "ManagerAuth::run_as("}
REQUESTS = {"batch", "batch_body", "response_json", "data", "raw", "acknowledged", "acknowledged_body", "send", "read"}


def require(condition, message):
    if not condition:
        raise ValueError(message)


def code(node):
    return node.text.decode()


def walk(node, kind):
    if node.type == kind:
        yield node
    for child in node.named_children:
        yield from walk(child, kind)


def parse(text):
    root = PARSER.parse(text.encode()).root_node
    require(not root.has_error, "Rust coverage parser could not read source; review extraction")
    return root


def functions(text):
    """Expand the two local method macros from their definitions, then parse Rust."""
    root = parse(text)
    macros = {code(node.child_by_field_name("name")): node for node in walk(root, "macro_definition")}
    result = {}
    for implementation in walk(root, "impl_item"):
        owner = code(implementation.child_by_field_name("type")).split("<")[0]
        body = implementation.child_by_field_name("body")
        for node in body.named_children:
            if node.type == "function_item":
                name = f'{owner}.{code(node.child_by_field_name("name"))}'
                require(name not in result, f"duplicate Rust method: {name}")
                result[name] = node
            elif node.type == "macro_invocation":
                name = code(node.child_by_field_name("macro"))
                require(name in {"list", "inventory_method"} and name in macros, f"review method macro: {name}")
                rule = next(walk(macros[name], "macro_rule"))
                bindings = [code(binding.child_by_field_name("name")) for binding in walk(rule, "token_binding_pattern")]
                tree = next(child for child in node.named_children if child.type == "token_tree")
                values = [code(child) for child in tree.named_children]
                require(len(bindings) == len(values), f"review method macro arguments: {name}")
                expanded = code(rule.child_by_field_name("right"))[1:-1]
                for binding, value in zip(bindings, values):
                    expanded = re.sub(re.escape(binding) + r"\b", lambda _: value, expanded)
                result.update(functions(f"impl {owner} {{ {expanded} }}"))
    return result


def field_call(node):
    function = node.child_by_field_name("function")
    if function is not None and function.type == "field_expression":
        return code(function.child_by_field_name("field")), function.child_by_field_name("value")
    return None, None


def routes(methods, name, seen=(), content_kind=None):
    require(name in methods and name not in seen, f"missing or recursive Rust method: {name}")
    body = methods[name].child_by_field_name("body")
    found = []
    for call in walk(body, "call_expression"):
        method, _ = field_call(call)
        if method not in REQUESTS:
            continue
        arguments = call.child_by_field_name("arguments").named_children
        require(len(arguments) >= 2 and re.fullmatch(r"Method::[A-Z]+", code(arguments[0])), f"review dispatch in {name}")
        array = arguments[1].child_by_field_name("value")
        require(array is not None and array.type == "array_expression", f"review route in {name}")
        alternatives = [[]]
        for segment in array.named_children:
            text = code(segment)
            if segment.type == "string_literal":
                values = [text[1:-1]]
            elif text == "self.kind.route()":
                require("ContentKind.route" in methods, "missing content route selector")
                variants = {}
                for arm in walk(methods["ContentKind.route"], "match_arm"):
                    pattern = code(arm.child_by_field_name("pattern"))
                    value = arm.child_by_field_name("value")
                    require(pattern.startswith("Self::") and value.type == "string_literal", "review content route selector")
                    variants[pattern.removeprefix("Self::")] = code(value)[1:-1]
                require(len(variants) == 3, "review content route variants")
                require(content_kind is None or content_kind in variants, "unknown content kind")
                values = [variants[content_kind]] if content_kind is not None else list(variants.values())
            elif match := re.fullmatch(r"stringify!\((\w+)\)", text):
                values = [match[1]]
            else:
                parameters = code(methods[name].child_by_field_name("parameters"))
                variable = re.match(r"&?(\w+)", text)
                require(variable is not None and re.search(rf"\b{variable[1]}\s*:", parameters), f"review dynamic route segment in {name}: {text}")
                values = [None]
            alternatives = [parts + [value] for parts in alternatives for value in values]
        found.append([(code(arguments[0]).removeprefix("Method::"), parts) for parts in alternatives])
    if found:
        require(len(found) == 1, f"expected one dispatch in {name}; review coverage mapping")
        return found[0]
    # A method that only streams a collection names its path in `pages(vec![...], query)`.
    streams = [code(call.child_by_field_name("arguments").named_children[0])
               for call in walk(body, "call_expression") if field_call(call)[0] == "pages"]
    if streams:
        require(len(streams) == 1, f"expected one page stream in {name}")
        path = re.fullmatch(r"vec!\[(.*?),?\s*\]", streams[0], re.DOTALL)
        require(path is not None, f"review page stream in {name}")
        parts = [part.strip().removesuffix(".into()") for part in path[1].split(",")]
        return [("GET", [part[1:-1] if part.startswith('"') else None for part in parts])]
    delegates = [method for call in walk(body, "call_expression")
                 for method, receiver in [field_call(call)] if receiver is not None and code(receiver) == "self"
                 and f'{name.split(".")[0]}.{method}' in methods]
    require(len(delegates) == 1, f"expected one dispatch or delegate in {name}")
    return routes(methods, f'{name.split(".")[0]}.{delegates[0]}', (*seen, name), content_kind)


def route_matches(route, operation, parameters):
    method, path = operation.split(" ", 1)
    expected = path.strip("/").split("/") if path != "/" else []
    verb, actual = route
    if method != verb or len(expected) != len(actual):
        return False
    for wanted, part in zip(expected, actual):
        if wanted.startswith("{"):
            parameter = next((p for p in parameters if p.get("in") == "path" and p["name"] == wanted[1:-1]), {})
            choices = parameter.get("schema", {}).get("enum")
            if part is not None and choices is not None and part not in choices:
                return False
        elif wanted != part:
            return False
    return True


def test_calls(text, scenario):
    root = parse(text)
    functions = [node for node in root.named_children if node.type == "function_item" and code(node.child_by_field_name("name")) == scenario]
    require(len(functions) == 1, f"missing named offline test: {scenario}")
    node = functions[0]
    attributes = []
    previous = node.prev_named_sibling
    while previous is not None and previous.type == "attribute_item":
        attributes.append(code(previous))
        previous = previous.prev_named_sibling
    require(any("test" in attribute for attribute in attributes) and not any("ignore" in attribute for attribute in attributes), f"coverage evidence must be an unignored test: {scenario}")
    body = node.child_by_field_name("body")
    bodies = [body]
    for current in bodies:
        for macro in walk(current, "macro_invocation"):
            name = code(macro.child_by_field_name("macro"))
            if name in {"assert", "assert_eq", "assert_ne", "matches"}:
                tree = next(child for child in macro.named_children if child.type == "token_tree")
                if name == "matches":
                    comma = next(child for child in tree.children if child.type == ",")
                    expression = tree.text[1:comma.start_byte - tree.start_byte].decode()
                else:
                    expression = code(tree)[1:-1]
                bodies.append(parse(f"fn assertion() {{ let _ = ({expression}); }}"))
    aliases = {}

    def owner(value):
        if value.type == "identifier":
            return aliases.get(code(value))
        if value.type in {"await_expression", "try_expression"}:
            return owner(value.named_children[0])
        if value.type == "call_expression":
            method, receiver = field_call(value)
            if method == "security" and receiver is not None and owner(receiver) == "IndexerClient":
                return "IndexerSecurity"
            if method in ACCESSORS:
                return ACCESSORS[method]
        return None

    for declaration in walk(body, "let_declaration"):
        pattern, value = declaration.child_by_field_name("pattern"), declaration.child_by_field_name("value")
        if pattern is not None and value is not None and pattern.type == "identifier":
            aliases[code(pattern)] = owner(value)
    calls = set()
    for call in (call for body in bodies for call in walk(body, "call_expression")):
        method, receiver = field_call(call)
        if call.parent is None or call.parent.type != "await_expression":
            continue
        following = call.parent.parent
        if following is not None and following.type == "field_expression" and code(following.child_by_field_name("field")) in {"is_err", "unwrap_err", "expect_err"}:
            continue
        if receiver is not None and (receiver_owner := owner(receiver)):
            calls.add(f"{receiver_owner}.{method}")
    require(any(code(call).startswith("Server::start(") for call in walk(body, "call_expression")), f"offline evidence must use the wire server: {scenario}")
    return calls, code(body)


def validate(root, operations, manifest):
    sources = {}
    for operation, evidence in manifest["typed"].items():
        require(operation in operations, f"typed operation absent from pinned specification: {operation}")
        source = root / evidence["source"]
        require(source.is_file(), f"missing source evidence for {operation}")
        if source not in sources:
            sources[source] = functions(source.read_text())
        methods = evidence.get("methods", [])
        require(methods, f"missing method mapping: {operation}")
        test_file, scenario = evidence["test"].split(":", 1)
        require(test_file.startswith("tests/") and test_file not in {"tests/live.rs", "tests/compatibility.rs"}, f"coverage needs offline evidence: {operation}")
        calls, body = test_calls((root / test_file).read_text(), scenario)
        for name in methods:
            kind = evidence.get("content_kind")
            if name.startswith("ContentFiles."):
                selections = {code(node) for node in walk(parse(f"fn evidence() {body}"), "scoped_identifier")}
                require(kind is not None and f"ContentKind::{kind}" in selections, f"test does not select the content kind: {operation}")
            require(any(route_matches(route, operation, operations[operation].get("parameters", [])) for route in routes(sources[source], name, content_kind=kind)), f"Rust route differs: {name} mapped to {operation}")
            if name in LOGINS:
                require(LOGINS[name] in body and "Agents.list" in calls, f"authentication evidence must exercise {name}")
            else:
                require(name in calls, f"offline test does not call {name}: {evidence['test']}")
