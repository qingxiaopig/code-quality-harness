import hashlib
from pathlib import Path

import yaml
from jsonschema import Draft202012Validator
from pydantic import ValidationError
from yaml.nodes import MappingNode
from yaml.tokens import AliasToken

from code_quality_harness.domain.errors import PolicyError
from code_quality_harness.domain.policy import PolicyDocument, PolicySource

MAX_POLICY_BYTES = 1024 * 1024


class UniqueKeyLoader(yaml.SafeLoader):
    def construct_mapping(
        self, node: MappingNode, deep: bool = False
    ) -> dict[object, object]:
        keys: set[str] = set()
        for key, _ in node.value:
            if key.tag != "tag:yaml.org,2002:str" or key.value in keys:
                raise PolicyError("Policy mappings require unique string keys")
            keys.add(key.value)
        return dict(super().construct_mapping(node, deep))


# Timestamp strings stay strings for JSON Schema and are parsed by Pydantic afterward.
UniqueKeyLoader.yaml_implicit_resolvers = {
    key: [
        (tag, regex) for tag, regex in resolvers if tag != "tag:yaml.org,2002:timestamp"
    ]
    for key, resolvers in yaml.SafeLoader.yaml_implicit_resolvers.items()
}

SCHEMA = PolicyDocument.model_json_schema()
VALIDATOR = Draft202012Validator(
    SCHEMA, format_checker=Draft202012Validator.FORMAT_CHECKER
)


def load_document(path: Path) -> tuple[PolicyDocument, PolicySource]:
    try:
        with path.open("rb") as stream:
            raw = stream.read(MAX_POLICY_BYTES + 1)
        if len(raw) > MAX_POLICY_BYTES:
            raise PolicyError("Policy document exceeds the size limit")
        text = raw.decode("utf-8-sig")
        if any(
            isinstance(token, AliasToken)
            for token in yaml.scan(text, Loader=UniqueKeyLoader)
        ):
            raise PolicyError(
                "YAML aliases are unsupported; use explicit rule inheritance"
            )
        data = yaml.load(text, Loader=UniqueKeyLoader)
        error = next(VALIDATOR.iter_errors(data), None)
        if error is not None:
            field = ".".join(str(part) for part in error.absolute_path) or "<root>"
            raise PolicyError(f"Policy failed JSON Schema validation at {field}")
        document = PolicyDocument.model_validate(data)
    except (OSError, UnicodeError, yaml.YAMLError, ValidationError, RecursionError):
        raise PolicyError("Invalid or unreadable policy document") from None
    return document, PolicySource(
        policy_id=document.policy_id,
        version=document.version,
        layer=document.layer,
        sha256=hashlib.sha256(raw).hexdigest(),
        location=path.name,
    )
