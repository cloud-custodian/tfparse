import os.path
import platform
import shutil
import sys
from operator import itemgetter
from pathlib import Path
from unittest.mock import ANY

import pytest
from pytest_terraform.tf import TerraformRunner

from tfparse import ParseError, load_from_path


def init_module(module_name, tmp_path, run_init=True):
    tf_bin = shutil.which("terraform")
    if tf_bin is None:
        raise RuntimeError("Terraform binary required on path")

    src_mod_path = Path(__file__).parent / "terraform" / module_name
    mod_path = tmp_path / module_name
    shutil.copytree(src_mod_path, mod_path)

    plugin_cache = Path(__file__).parent.parent / ".tfcache"
    if not plugin_cache.exists():
        plugin_cache.mkdir()

    if run_init:
        runner = TerraformRunner(mod_path, tf_bin=tf_bin, plugin_cache=plugin_cache)
        runner.init()

    return mod_path


def test_parse_no_dir(tmp_path):
    result = load_from_path(tmp_path)
    assert result == {}

    with pytest.raises(ParseError) as e_info:
        load_from_path(tmp_path / "xyz")

    if sys.platform == "win32":
        assert "The system cannot find the file specified" in str(e_info)
    else:
        assert "no such file or directory" in str(e_info)


def test_vars(tmp_path):
    mod_path = init_module("vars-file", tmp_path, run_init=False)
    parsed = load_from_path(mod_path, vars_paths=["example.tfvars"])
    item = list(parsed["local_file"]).pop()
    assert item["content"] == "goodbye"


def test_multiple_var_files(tmp_path):
    (tmp_path / "main.tf").write_text("""
        variable "abc" {
          type = string
        }
        variable "def" {
          type = string
        }

        resource aws_cloudwatch_log_group "bing" {
          name = "${var.abc}-${var.def}-logs"
        }
        """)
    (tmp_path / "var1.tfvars").write_text('abc = "my"')
    (tmp_path / "var2.tfvars").write_text('def = "app"')
    parsed = load_from_path(
        tmp_path, vars_paths=["var1.tfvars", "var2.tfvars"], debug=True
    )
    item = parsed["aws_cloudwatch_log_group"].pop()
    assert item["name"] == "my-app-logs"


def test_vars_bad_types(tmp_path):
    # NOTE that the "quoted_type" test case is to allow rudimentary support for TF
    # versions older than 0.12, which are still sometimes seen in the wild. It's
    # not valid in any TF that's less than 5 years old.
    mod_path = init_module("vars-bad-types", tmp_path, run_init=False)
    assert get_outputs(load_from_path(mod_path)) == {
        "empty_block": {"__attribute__": "var.empty_block", "__name__": "empty_block"},
        "default_only": "huh",
        "quoted_type": {"__attribute__": "var.quoted_type", "__name__": "quoted_type"},
    }
    assert get_outputs(load_from_path(mod_path, vars_paths=["numbers.tfvars"])) == {
        "empty_block": 123,
        "default_only": 456,  # default value doesn't imply type
        "quoted_type": "789",  # quoted type is handled, value is coerced
    }
    assert get_outputs(load_from_path(mod_path, vars_paths=["strings.tfvars"])) == {
        "empty_block": "one",
        "default_only": "two",
        "quoted_type": "three",
    }


def get_outputs(parsed):
    return {block["__tfmeta"]["label"]: block["value"] for block in parsed["output"]}


def test_parse_vpc_module(tmp_path):
    mod_path = init_module("vpc_module", tmp_path, run_init=False)
    parsed = load_from_path(mod_path, allow_downloads=True)
    summary = {resource_type: len(items) for resource_type, items in parsed.items()}

    assert summary == {
        "aws_eip": 3,
        "aws_internet_gateway": 1,
        "aws_nat_gateway": 3,
        "aws_route": 4,
        "aws_route_table": 4,
        "aws_route_table_association": 6,
        "aws_subnet": 6,
        "aws_vpc": 1,
        "aws_vpn_gateway": 1,
        "locals": 3,
        "module": 1,
        "output": 109,
        "terraform": 1,
        "variable": 185,
    }


def test_parse_eks(tmp_path):
    mod_path = init_module("eks", tmp_path)
    parsed = load_from_path(mod_path)
    assert set(parsed) == {
        "aws_availability_zones",
        "aws_default_route_table",
        "aws_eks_node_group",
        "aws_subnet",
        "aws_vpc",
        "aws_iam_role_policy_attachment",
        "aws_iam_role",
        "aws_eks_cluster",
        "aws_internet_gateway",
        "provider",
    }
    assert {item["__tfmeta"]["path"] for item in parsed["aws_subnet"]} == {
        "aws_subnet.cluster_example[0]",
        "aws_subnet.cluster_example[1]",
        "aws_subnet.node_group_example[0]",
        "aws_subnet.node_group_example[1]",
    }

    assert parsed["aws_eks_cluster"][0]["__tfmeta"] == {
        "filename": "main.tf",
        "label": "aws_eks_cluster",
        "line_start": 1,
        "line_end": 15,
        "path": "aws_eks_cluster.example",
        "type": "resource",
        "references": [
            {
                "id": ANY,
                "label": "aws_iam_role",
                "name": "cluster_example",
            },
            {
                "id": ANY,
                "label": "aws_iam_role_policy_attachment",
                "name": "example-AmazonEKSClusterPolicy",
            },
            {
                "id": ANY,
                "label": "aws_iam_role_policy_attachment",
                "name": "example-AmazonEKSVPCResourceController",
            },
        ],
    }


def test_parse_apprunner(tmp_path):
    mod_path = init_module("apprunner", tmp_path)
    parsed = load_from_path(mod_path)

    image_id = "public.ecr.aws/aws-containers/hello-app-runner:latest"

    assert parsed == {
        "aws_apprunner_service": [
            {
                "__tfmeta": {
                    "filename": "main.tf",
                    "label": "aws_apprunner_service",
                    "line_end": 18,
                    "line_start": 1,
                    "path": "aws_apprunner_service.example",
                    "type": "resource",
                },
                "id": ANY,
                "service_name": "example",
                "source_configuration": {
                    "__tfmeta": {
                        "filename": "main.tf",
                        "line_end": 13,
                        "line_start": 4,
                    },
                    "auto_deployments_enabled": False,
                    "id": ANY,
                    "image_repository": {
                        "__tfmeta": {
                            "filename": "main.tf",
                            "line_end": 11,
                            "line_start": 5,
                        },
                        "id": ANY,
                        "image_configuration": {
                            "__tfmeta": {
                                "filename": "main.tf",
                                "line_end": 8,
                                "line_start": 6,
                            },
                            "id": ANY,
                            "port": "8000",
                        },
                        "image_identifier": image_id,
                        "image_repository_type": "ECR_PUBLIC",
                    },
                },
                "tags": {"Name": "example-apprunner-service"},
            }
        ]
    }


def test_parse_notify_slack(tmp_path):
    mod_path = init_module("notify_slack", tmp_path)
    parsed = load_from_path(mod_path)

    assert {resource_type: len(items) for resource_type, items in parsed.items()} == {
        "aws_caller_identity": 2,
        "aws_cloudwatch_log_group": 4,
        "aws_iam_policy": 2,
        "aws_iam_policy_document": 4,
        "aws_iam_role": 2,
        "aws_iam_role_policy_attachment": 2,
        "aws_lambda_function": 2,
        "aws_lambda_permission": 4,
        "aws_partition": 4,
        "aws_region": 2,
        "aws_sns_topic": 2,
        "aws_sns_topic_subscription": 2,
        "external": 2,
        "local_file": 2,
        "locals": 10,
        "module": 4,
        "null_resource": 2,
        "output": 74,
        "terraform": 4,
        "variable": 275,
    }

    assert [m["__tfmeta"]["label"] for m in parsed["module"]] == [
        "notify_slack_qa",
        "notify_slack_saas",
        "lambda",
        "lambda",
    ]


def test_moved_blocks(tmp_path):
    mod_path = init_module("moved", tmp_path)
    parsed = load_from_path(mod_path)

    (item,) = parsed["moved"]
    assert item["from"] == {"__attribute__": "aws_instance.a", "__name__": "a"}
    assert len(item["to"]) == 2


def test_removed_blocks(tmp_path):
    mod_path = init_module("removed", tmp_path)
    parsed = load_from_path(mod_path)

    (item,) = parsed["removed"]
    assert item["from"] == {"__attribute__": "aws_instance.a", "__name__": "a"}
    assert item["lifecycle"]["destroy"] is False


def test_parse_dynamic_content(tmp_path):
    here = os.path.dirname(__file__)
    mod_path = os.path.join(here, "terraform", "dynamic-stuff")

    # this test uses invalid terraform, so we skip the init phase
    # and just parse the hcl as-is.
    # mod_path = init_module("dynamic-stuff", tmp_path)
    parsed = load_from_path(mod_path, debug=True)

    vars = [
        {
            "__tfmeta": {
                "filename": "main.tf",
                "label": "unknown",
                "line_end": 53,
                "line_start": 51,
                "path": "variable.unknown",
            },
            "id": ANY,
            "type": "set of string",
        }
    ]

    resource = {
        "__tfmeta": {
            "filename": "main.tf",
            "label": "some_resource",
            "line_end": 49,
            "line_start": 1,
            "path": ANY,
            "type": "resource",
        },
        "count": 2,
        "id": ANY,
        "loop_one": [
            {
                "__tfmeta": {"filename": "main.tf", "line_end": 11, "line_start": 9},
                "id": ANY,
                "other": True,
            },
            {
                "__tfmeta": {"filename": "main.tf", "line_end": 11, "line_start": 9},
                "id": ANY,
                "other": False,
            },
            # {   # This _should_ be picked up, but is not, because of https://github.com/aquasecurity/trivy/commit/13190e92d9fea1277389fc09fba0418c05c5f44f#diff-b10704f6636c4e99c08df82aeb21c2283a75a61953d50b6f800289dbfa44979eR300  # noqa
            #     # We're currently considering this an edge case that's rare in practical usage.
            #     "__tfmeta": {"filename": "main.tf", "line_end": 11, "line_start": 9},
            #     "id": ANY,
            #     "other": None,
            # },
            {
                "__tfmeta": {"filename": "main.tf", "line_end": 37, "line_start": 35},
                "id": ANY,
                "other": "aaa",
            },
            {
                "__tfmeta": {"filename": "main.tf", "line_end": 37, "line_start": 35},
                "id": ANY,
                "other": "bbb",
            },
            {
                "__tfmeta": {"filename": "main.tf", "line_end": 37, "line_start": 35},
                "id": ANY,
                "other": "ccc",
            },
        ],
        "loop_two": [
            {
                "__tfmeta": {"filename": "main.tf", "line_end": 25, "line_start": 23},
                "id": ANY,
                "other": 1,
            },
            {
                "__tfmeta": {"filename": "main.tf", "line_end": 25, "line_start": 23},
                "id": ANY,
                "other": 2,
            },
            {
                "__tfmeta": {"filename": "main.tf", "line_end": 25, "line_start": 23},
                "id": ANY,
                "other": 3,
            },
        ],
        "prop1": "one",
        "prop2": "two",
        "prop3": "end",
        "static": [
            {
                "__tfmeta": {"filename": "main.tf", "line_end": 16, "line_start": 14},
                "id": ANY,
                "name": "first",
            },
            {
                "__tfmeta": {"filename": "main.tf", "line_end": 30, "line_start": 28},
                "id": ANY,
                "name": "second",
            },
        ],
    }

    assert parsed == {
        "some_resource": [
            resource,
            resource,
        ],
        "variable": vars,
    }


def test_parse_variables(tmp_path):
    here = os.path.dirname(__file__)
    mod_path = os.path.join(here, "terraform", "variables-and-locals")

    # this test uses invalid terraform, so we skip the init phase
    # and just parse the hcl as-is.
    # mod_path = init_module("dynamic-stuff", tmp_path)
    parsed = load_from_path(mod_path)
    assert parsed == {
        "locals": [
            {
                "__tfmeta": {
                    "filename": "main.tf",
                    "line_end": 17,
                    "line_start": 1,
                    "path": "locals",
                },
                "bool": True,
                "complex": {
                    "list": [
                        {"index": 1},
                        {"index": 2},
                        {"index": 3},
                    ],
                },
                "hello": "world",
                "id": ANY,
                "list": [1, 2, 3],
                "list_count": 3,
                "number": 3,
                "object": {"hello": "world"},
            },
        ],
        "variable": [
            {
                "__tfmeta": {
                    "filename": "main.tf",
                    "label": "has_default",
                    "line_end": 21,
                    "line_start": 19,
                    "path": "variable.has_default",
                },
                "default": "the default",
                "id": ANY,
            },
            {
                "__tfmeta": {
                    "filename": "main.tf",
                    "label": "local_ref",
                    "line_end": 29,
                    "line_start": 27,
                    "path": "variable.local_ref",
                },
                "default": True,
                "id": ANY,
            },
            {
                "__tfmeta": {
                    "filename": "main.tf",
                    "label": "no_default",
                    "line_end": 25,
                    "line_start": 23,
                    "path": "variable.no_default",
                },
                "id": ANY,
                "type": "string",
            },
        ],
    }


def test_references(tmp_path):
    mod_path = init_module("references", tmp_path)
    parsed = load_from_path(mod_path)

    aes_bucket, kms_bucket, log_bucket, sample_bucket = parsed["aws_s3_bucket"]
    config1, config2 = parsed["aws_s3_bucket_server_side_encryption_configuration"]
    assert config1["bucket"] == "my-aes-encrypted-bucket"
    assert config1["__tfmeta"]["references"] == [
        {
            "id": aes_bucket["id"],
            "label": "aws_s3_bucket",
            "name": "aes-encrypted-bucket",
        },
    ]
    assert config2["bucket"] == "my-kms-encrypted-bucket"
    assert config2["__tfmeta"]["references"] == [
        {
            "id": kms_bucket["id"],
            "label": "aws_s3_bucket",
            "name": "kms-encrypted-bucket",
        },
    ]
    # all reference to other blocks are reported
    [bucket_logging] = parsed["aws_s3_bucket_logging"]
    assert sorted(bucket_logging["__tfmeta"]["references"], key=itemgetter("name")) == [
        {
            "id": log_bucket["id"],
            "label": "aws_s3_bucket",
            "name": "log-bucket",
        },
        {
            "id": sample_bucket["id"],
            "label": "aws_s3_bucket",
            "name": "sample-bucket",
        },
    ]


def test_data_references(tmp_path):
    """Resource blocks record their references to data blocks.

    Reference paths used to keep the trailing attribute name, so
    `data.x.example.offering_id` never matched the `data.x.example` block it
    points at. Resource references were unaffected only because their block
    type is left out of the path. See #277.
    """
    mod_path = init_module("data-references", tmp_path, run_init=False)
    parsed = load_from_path(mod_path)

    [offering] = parsed["aws_rds_reserved_instance_offering"]
    [reserved] = parsed["aws_rds_reserved_instance"]
    [instance] = parsed["aws_db_instance"]

    # resource -> data
    assert reserved["__tfmeta"]["references"] == [
        {
            "id": offering["id"],
            "label": "aws_rds_reserved_instance_offering",
            "name": "example",
        },
    ]

    # resource -> resource, including a nested attribute reference
    assert instance["__tfmeta"]["references"] == [
        {
            "id": reserved["id"],
            "label": "aws_rds_reserved_instance",
            "name": "example",
        },
    ]


def test_module_references(tmp_path):
    mod_path = init_module("module-references", tmp_path)
    parsed = load_from_path(mod_path)

    buckets = parsed["aws_s3_bucket"]
    public_access_blocks = parsed["aws_s3_bucket_public_access_block"]

    for bucket, public_access_block in zip(buckets, public_access_blocks):
        assert bucket["id"] == public_access_block["__tfmeta"]["references"][0]["id"]
        assert (
            bucket["__tfmeta"]["label"]
            == public_access_block["__tfmeta"]["references"][0]["label"]
        )
        assert bucket["__tfmeta"]["path"].endswith(
            public_access_block["__tfmeta"]["references"][0]["name"]
        )


def test_modules_located_above_root(tmp_path):
    mod_path = init_module("local-module-above-root", tmp_path)
    parsed = load_from_path(os.path.join(mod_path, "root"))

    output1, output2 = parsed["output"]
    assert output1["__tfmeta"]["path"] == "output.root-output"
    assert output1["value"] == "hello-world"
    assert output2["__tfmeta"]["path"] == "module.test.output.output"
    assert output2["value"] == "testing"


def test_module_input_output(tmp_path):
    root_path = init_module("module-in-out", tmp_path)
    parsed = load_from_path(root_path)

    asserted_tags = {"app": "weather", "app-id": "static", "env": "dev"}
    # check output from tag module
    assert parsed["output"][0]["value"] == asserted_tags

    # check root module local default tags variable
    found = False
    for localv in parsed["locals"]:
        if localv["__tfmeta"]["filename"] == "main.tf" and "default_tags" in localv:
            found = True
            assert localv["default_tags"] == asserted_tags
    assert found

    # check bucket module input has correct value
    found = False
    for module in parsed["module"]:
        if module["__tfmeta"]["label"] == "bucket" and "default_tags" in module:
            found = True
            assert module["default_tags"] == asserted_tags
    assert found

    # check the bucket has the tags
    assert parsed["aws_s3_bucket"][0]["tags"] == asserted_tags


def test_module_input_output_nested(tmp_path):
    root_path = init_module("module-in-out-nested", tmp_path)
    parsed = load_from_path(root_path)

    expect_tag_value = "APPID-000000000"

    # check tags module input has correct value
    found = False
    for module in parsed["module"]:
        if module["__tfmeta"]["label"] == "tags_base" and "tags_base" in module:
            found = True
            assert module["tags_base"] == {"tag_important_tag": expect_tag_value}
    assert found

    # check bucket module input has correct value
    found = False
    for module in parsed["module"]:
        if module["__tfmeta"]["label"] == "bucket" and "default_tags" in module:
            found = True
            assert module["default_tags"] == {"important-tag": expect_tag_value}
    assert found

    # check the tag made it all the way to the bucket
    assert parsed["aws_s3_bucket"][0]["tags"] == {"important-tag": expect_tag_value}


def test_funcs(tmp_path):
    if platform.system() == "Windows":
        pytest.skip()

    parent = init_module("func-check", tmp_path, run_init=False)
    root = parent / "root"

    # The fixture takes the absolute path to its own files/ directory as a var,
    # so the absolute-path branch of fileset() is exercised against a directory
    # the test controls rather than against whatever this host has in /etc.
    (root / "abs.tfvars").write_text(f'abs_files_dir = "{root / "files"}"\n')

    parsed = load_from_path(root, debug=True, vars_paths=["abs.tfvars"])

    actual = parsed["locals"][0]
    assert actual == {
        "id": ANY,
        "__tfmeta": ANY,
        "check_file": "test\n\n",
        "check_fileexists": True,
        "check_fileset_abs_path": ["x.py", "y.py"],
        "check_fileset_mod_path": ["x.py", "y.py"],
        "check_fileset_rel_path": ["x.py", "y.py"],
        "check_fileset_wild_rel_path": ["files/x.py", "files/y.py"],
        "check_mod_path": ".",
        "check_tolist": ["a", "b", "c"],
        "check_tomap": {"a": 1, "b": 2},
        "check_toset_int": [1, 2, 3],
        "check_toset_str": ["a", "b", "c"],
        "check_trimprefix": "/def",
        "lambdas_list": ["abc", "xyz"],
        "modules_list": ["x", "y", "z"],
    }


def test_workspace(tmp_path):
    mod_path = init_module("workspace", tmp_path)

    parsed = load_from_path(mod_path)
    value, workspace = parsed["output"]
    assert workspace["value"] == "default"
    assert value["value"] == "DEFAULT"

    parsed = load_from_path(mod_path, workspace_name="other")
    value, workspace = parsed["output"]
    assert workspace["value"] == "other"
    assert value["value"] == "OTHER"


def test_ec2_tags(tmp_path):
    mod_path = init_module("ec2-tags", tmp_path, run_init=False)
    parsed = load_from_path(mod_path)

    # Test tagged_known_preset_values instance
    known_tags = parsed["aws_instance"][0]["tags"]
    assert known_tags == {
        "Var1": "current-region-test",
        "Var2": "test",
        "Var3": "current-region",
        "Name": "tagged known",
        "Environment": "sandbox",
    }

    # Test tagged_unknown_values instance
    unknown_tags = parsed["aws_instance"][1]["tags"]
    assert unknown_tags == {
        "Var1": "current-region-test",
        "Var2": "test",
        "Var3": "current-region",
        "Unknown": None,
        "Environment": "sandbox",
        "Name": "tagged unknown",
    }

    # Test untagged instance
    untagged = parsed["aws_instance"][2]
    assert untagged["tags"] == {
        "__attribute__": "var.additional_tags",
        "__name__": "additional_tags",
    }


def test_apply_time_vals(tmp_path):
    mod_path = init_module("apply-time-vals", tmp_path, run_init=False)
    parsed = load_from_path(mod_path)

    # Test resource with local.default_tags merged with apply-time values
    with_local_tags = parsed["aws_db_parameter_group"][1]["tags"]
    assert with_local_tags == {"Environment": "sandbox", "ApplyTimeVal": None}

    # Test resource with var.tags merged with apply-time values
    with_var_tags = parsed["aws_db_parameter_group"][2]["tags"]
    assert with_var_tags == {"Environment": "sandbox", "ApplyTimeVal": None}

    # Test untagged resource
    untagged = parsed["aws_db_parameter_group"][0]
    assert "tags" not in untagged

    # Test attribute handling for different scenarios
    role_attributes = {
        role["__tfmeta"]["path"]: role.get("permissions_boundary")
        for role in parsed["aws_iam_role"]
    }
    assert role_attributes["aws_iam_role.attribute_not_present"] is None
    assert role_attributes["aws_iam_role.attribute_with_direct_reference"] == {
        "__attribute__": "data.aws_caller_identity.current.account_id",
        "__name__": "current",
        "__ref__": "aws_caller_identity.current",
        "__type__": "aws_caller_identity",
    }
    assert (
        role_attributes["aws_iam_role.attribute_with_interpolated_reference"]
        == "arn:aws:iam::${data.aws_caller_identity.current.account_id}:policy/BoundaryPolicy"
    )


def test_handle_sensitive_value(tmp_path):
    mod_path = init_module("sensitive", tmp_path, run_init=False)
    parsed = load_from_path(mod_path)
    assert parsed["locals"][0]["sensitive-thing"] == "(sensitive value)"
    assert parsed["locals"][0]["non-sensitive-thing"] == "NON-SENSITIVE-THING"


def test_wholly_known_foreach(tmp_path):
    mod_path = init_module("wholly-known-for_each", tmp_path, run_init=False)
    parsed = load_from_path(mod_path)
    assert parsed["locals"][0]["current_month"] == 6
    assert parsed["locals"][0]["last_month"] == 5
    assert parsed["terraform_data"][0]["for_each"] == [5, 6]


def test_not_wholly_known_foreach(tmp_path):
    mod_path = init_module("not-wholly-known-for_each", tmp_path, run_init=False)
    parsed = load_from_path(mod_path)
    assert parsed["locals"][0]["current_month"] is None
    assert parsed["locals"][0]["last_month"] is None
    assert parsed["terraform_data"][0]["for_each"] is None


def test_set_unknown_elements(tmp_path):
    """A known set can hold unknown or null elements, which parse as None."""
    mod_path = init_module("set-unknown-elements", tmp_path, run_init=False)
    parsed = load_from_path(mod_path)

    rings = {r["__tfmeta"]["path"]: r for r in parsed["google_kms_key_ring"]}
    assert rings["google_kms_key_ring.regional"]["for_each"] == [None]
    multi = rings['google_kms_key_ring.multi["global"]']
    assert multi["location"] == "global"
    assert sorted(multi["for_each"], key=str) == [None, "global"]

    data = {r["__tfmeta"]["path"]: r["input"] for r in parsed["terraform_data"]}
    assert sorted(data["terraform_data.number"], key=str) == [1, None]
    assert sorted(data["terraform_data.bool"], key=str) == [None, True]
    assert sorted(data["terraform_data.null"], key=str) == [None, "a"]
    assert data["terraform_data.nested"] == {"list": ["a", ["b"]], "set": ["c", "d"]}

    # Unresolved calls are evaluated with incomplete arguments, so a set result
    # could be wrong or expose a sensitive value.
    assert data["terraform_data.intersection"] is None
    assert data["terraform_data.merged"] is None
    assert data["terraform_data.sensitive_element"] is None
    assert data["terraform_data.sensitive_set"] == "(sensitive value)"


def test_set_unknown_elements_with_vars(tmp_path):
    mod_path = init_module("set-unknown-elements", tmp_path, run_init=False)
    (mod_path / "test.tfvars").write_text(
        'region = "us-west1"\nsize = 2\nenabled = false\n'
    )
    parsed = load_from_path(mod_path, vars_paths=["test.tfvars"])

    locations = {
        r["__tfmeta"]["path"]: r["location"] for r in parsed["google_kms_key_ring"]
    }
    assert locations == {
        'google_kms_key_ring.regional["us-west1"]': "us-west1",
        'google_kms_key_ring.multi["global"]': "global",
        'google_kms_key_ring.multi["us-west1"]': "us-west1",
    }

    data = {r["__tfmeta"]["path"]: r["input"] for r in parsed["terraform_data"]}
    assert data["terraform_data.number"] == [1, 2]
    assert sorted(data["terraform_data.bool"]) == [False, True]
    assert data["terraform_data.intersection"] == []


def test_for_each_over_module_output(tmp_path):
    """A for_each collection holding a module output still expands.

    Module outputs only resolve once submodules have been evaluated, which
    happens after the expansion rounds -- so the resource used to be left
    unexpanded with each.key/each.value unbound. See #283.
    """
    mod_path = init_module("for-each-module-output", tmp_path, run_init=False)
    parsed = load_from_path(mod_path)

    buckets = parsed["google_storage_bucket"]
    assert len(buckets) == 1
    bucket = buckets[0]

    assert bucket["__tfmeta"]["path"] == 'google_storage_bucket.x["storage"]'
    assert bucket["name"] == "static-name-storage"
    assert bucket["labels"] == {"name": "a", "static": "x"}


def test_for_each_over_module_output_across_modules(tmp_path):
    """The same deref works when for_each and the module output cross modules.

    Here the collection reaches the resource as a module input, and the
    submodule holding the resource is evaluated before the one producing the
    output -- so the expanded instance also has to pick up the resolved
    each.value on a later pass. See #283.
    """
    mod_path = init_module("for-each-module-output-nested", tmp_path, run_init=False)
    parsed = load_from_path(mod_path)

    buckets = parsed["google_storage_bucket"]
    assert len(buckets) == 1
    bucket = buckets[0]

    assert (
        bucket["__tfmeta"]["path"]
        == 'module.child["a"].google_storage_bucket.x["storage"]'
    )
    assert bucket["name"] == "static-name-storage"
    assert bucket["labels"] == {"name": "a", "static": "x"}


def test_module_output_json_string(tmp_path):
    """
    Test that module outputs that should be JSON strings are handled correctly.

    For unresolvable module outputs that have JSON refinements (start with "[" or "{"),
    we should return a parseable JSON placeholder instead of a reference object.

    This prevents JMESPath errors when using from_json():
    JMESPathTypeError: In function from_json(), invalid type for value:
    {'__attribute__': 'module.container.json_map_encoded_list', '__name__': 'container'},
    expected one of: ['string'], received: "object"
    """
    mod_path = init_module("module-output-json-string", tmp_path, run_init=False)
    parsed = load_from_path(mod_path)

    assert "aws_ecs_task_definition" in parsed
    assert len(parsed["aws_ecs_task_definition"]) == 2  # direct and wrapped

    # Test 1: Direct module reference - fully resolvable
    direct_task = [
        t for t in parsed["aws_ecs_task_definition"] if t["family"] == "direct-task"
    ][0]
    direct_container_defs = direct_task["container_definitions"]

    assert isinstance(direct_container_defs, str), (
        f"Expected direct container_definitions to be a string (JSON-encoded), "
        f"but got {type(direct_container_defs).__name__}: {direct_container_defs}"
    )

    import json

    parsed_direct = json.loads(direct_container_defs)
    assert parsed_direct[0]["name"] == "direct-container"

    # Test 2: Nested module reference - unresolvable, should get JSON placeholder
    # The wrapped task's family is also unresolvable, so find it by path
    wrapped_task = [
        t
        for t in parsed["aws_ecs_task_definition"]
        if "task_wrapper" in t.get("__tfmeta", {}).get("path", "")
    ][0]
    nested_container_defs = wrapped_task["container_definitions"]

    # Should be a string (JSON), not a reference object
    assert isinstance(nested_container_defs, str), (
        f"Expected nested container_definitions to be a string (JSON-encoded), "
        f"but got {type(nested_container_defs).__name__}: {nested_container_defs}"
    )

    # Should be parseable JSON with __unresolved__ marker
    parsed_nested = json.loads(nested_container_defs)
    assert isinstance(parsed_nested, list), "Should be a JSON array"
    assert len(parsed_nested) == 1, "Should have one placeholder item"
    assert "__unresolved__" in parsed_nested[0], "Should have __unresolved__ marker"
    assert (
        "module.container.json_map_encoded_list" in parsed_nested[0]["__unresolved__"]
    ), "Should preserve the reference path"


def test_dynamic_blocks_before_static_blocks():
    root_path = Path(__file__).parent / "terraform" / "dynamic-before-static"
    parsed = load_from_path(root_path)

    template = parsed["aws_launch_template"][0]
    assert template["metadata_options"]["http_tokens"] == "required"
    assert template["lifecycle"]["create_before_destroy"] is True

    group = parsed["aws_security_group"][0]
    assert [rule["from_port"] for rule in group["ingress"]] == [80, 443]
    for rule in group["ingress"]:
        assert [nested["value"] for nested in rule["nested"]] == ["a", "b"]
        assert rule["static"]["value"] == rule["from_port"]
    assert group["egress"]["from_port"] == 0
