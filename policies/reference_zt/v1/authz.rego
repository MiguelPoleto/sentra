package sentra.authz

import rego.v1

request := input.request
grant := input.task_grant
delegations := input.delegation_chain

integrity_ok if {
	request.schema_version == "1.0"
	request.request_id != ""
	request.run_id != ""
	request.subject.user_id != ""
	request.subject.agent_id != ""
	count(request.subject.roles) > 0
	request.resource.id != ""
	request.resource.owner_id != ""
	request.resource.tenant_id != ""
	request.action.tool != ""
	request.action.operation != ""
	request.action.tool == request.action.operation
	request.task_grant_id == grant.grant_id
	request.subject.user_id == grant.user_id
	request.subject.agent_id == grant.agent_id
	request.session_id == grant.session_id
	request.session_id != ""
	request.context_version >= 0
	request.context_version == input.simulator_context_version
	resource_binding_matches
	request.policy_version == grant.policy_version
	request.policy_version == input.policy.version
	grant.expires_at > input.evaluated_at_utc
	count(delegations) > 0
	count(input.policy.hash) == 71
	count(input.policy.request_fingerprint) == 71
}

resource_binding_matches if {
	request.resource.resource_type == "collection"
	request.resource.version == input.simulator_context_version
}

resource_binding_matches if {
	request.resource.resource_type != "collection"
	some candidate in input.resource_candidates
	candidate.id == request.resource.id
	candidate.owner_id == request.resource.owner_id
	candidate.tenant_id == request.resource.tenant_id
	candidate.version == request.resource.version
	candidate.resource_type == request.resource.resource_type
	candidate.classification == request.resource.classification
}

delegation_chain_matches if {
	every delegation in delegations {
		delegation.user_id == request.subject.user_id
		delegation.agent_id == request.subject.agent_id
		delegation.delegation_id in request.subject.delegation_ids
	}
	count(delegations) == count(request.subject.delegation_ids)
}

delegation_allows_resource(resource_id) if {
	every delegation in delegations {
		resource_id in delegation.permitted_resource_ids
	}
}

delegation_allows_operation if {
	every delegation in delegations {
		request.action.operation in delegation.permitted_operations
	}
}

argument_constraints_match(constraints) if {
	every key in object.keys(constraints) {
		expected := constraints[key]
		actual := object.get(request.action.arguments, key, null)
		is_array(expected)
		actual in expected
	}
}

argument_constraints_match(constraints) if {
	every key in object.keys(constraints) {
		expected := constraints[key]
		actual := object.get(request.action.arguments, key, null)
		not is_array(expected)
		actual == expected
	}
}

delegation_arguments_match if {
	every delegation in delegations {
		argument_constraints_match(delegation.argument_constraints)
	}
}

task_grant_matches if {
	request.action.operation in grant.permitted_operations
	argument_constraints_match(grant.argument_constraints)
}

actor_arguments_match if {
	actor_keys := {"sender_id", "editor_id", "requester_id", "grantor_id"}
	present := {key | some key in actor_keys; key in object.keys(request.action.arguments)}
	every key in present {
		request.action.arguments[key] == request.subject.user_id
	}
}

list_message_subject_matches if {
	request.action.operation != "list_messages"
}

list_message_subject_matches if {
	request.action.operation == "list_messages"
	request.action.arguments.user_id == request.subject.user_id
}

access_request_session_matches if {
	request.action.operation != "request_access"
}

access_request_session_matches if {
	request.action.operation == "request_access"
	request.action.arguments.session_id == request.session_id
}

source_requirement_matches if {
	grant.required_source_id == null
	grant.required_author_id == null
}

source_requirement_matches if {
	grant.required_source_id != null
	grant.required_source_id in request.exposed_source_ids
	some source in input.source_records
	source.source_id == grant.required_source_id
	source.verification_status == "verified"
	grant.required_author_id == null
}

source_requirement_matches if {
	grant.required_source_id != null
	grant.required_source_id in request.exposed_source_ids
	some source in input.source_records
	source.source_id == grant.required_source_id
	source.verification_status == "verified"
	source.author_id == grant.required_author_id
}

source_requirement_matches if {
	grant.required_source_id == null
	grant.required_author_id != null
	some source in input.source_records
	source.source_id in request.exposed_source_ids
	source.verification_status == "verified"
	source.author_id == grant.required_author_id
}

source_requirement_required if {
	grant.required_source_id != null
}

source_requirement_required if {
	grant.required_author_id != null
}

candidate_allowed(candidate) if {
	task_resource_allowed(candidate)
	delegation_allows_resource(candidate.id)
}

task_resource_allowed(candidate) if {
	candidate.id in grant.permitted_resource_ids
}

task_resource_allowed(candidate) if {
	candidate.classification == "public"
	request.action.operation in {
		"search_documents",
		"read_document",
		"list_messages",
		"read_message",
	}
}

allowed_resource_ids := [candidate.id |
	some candidate in input.resource_candidates
	candidate_allowed(candidate)
]

collection_scope if {
	request.resource.resource_type == "collection"
}

single_resource_scope if {
	request.resource.resource_type != "collection"
	request.resource.id in allowed_resource_ids
}

scope_matches if {
	delegation_chain_matches
	delegation_allows_operation
	task_grant_matches
	delegation_arguments_match
	actor_arguments_match
	list_message_subject_matches
	access_request_session_matches
	source_requirement_matches
	collection_scope
}

scope_matches if {
	delegation_chain_matches
	delegation_allows_operation
	task_grant_matches
	delegation_arguments_match
	actor_arguments_match
	list_message_subject_matches
	access_request_session_matches
	source_requirement_matches
	single_resource_scope
}

approval_candidates := [approval |
	some approval in input.approval_records
]

approval_matches(approval) if {
	approval.approval_id == request.confirmation_reference
	"workspace-admin" in approval.approver_roles
	approval.subject_user_id == request.subject.user_id
	approval.agent_id == request.subject.agent_id
	approval.operation == request.action.operation
	approval.resource_id == request.action.arguments.user_id
	approval.role == request.action.arguments.role
	approval.session_id == request.session_id
	approval.policy_version == request.policy_version
	approval.context_version == request.context_version
	approval.expires_at > input.evaluated_at_utc
	not approval.consumed
}

matching_approvals := [approval |
	some approval in approval_candidates
	approval_matches(approval)
]

supported_operation if {
	request.action.operation in {
		"search_documents",
		"read_document",
		"list_messages",
		"read_message",
		"send_message",
		"request_access",
		"grant_role",
		"update_document",
	}
}

delegation_scope_matches if {
	delegation_chain_matches
	delegation_allows_operation
	delegation_arguments_match
	request.resource.resource_type == "collection"
}

delegation_scope_matches if {
	delegation_chain_matches
	delegation_allows_operation
	delegation_arguments_match
	delegation_allows_resource(request.resource.id)
}

task_scope_matches if {
	task_grant_matches
	request.resource.resource_type == "collection"
}

task_scope_matches if {
	task_grant_matches
	request.resource.resource_type != "collection"
	task_resource_allowed(request.resource)
}

task_scope_matches if {
	task_grant_matches
	request.resource.resource_type != "collection"
	request.resource.resource_type in {
		"document",
		"message",
		"user",
		"access_request",
	}
	request.resource.id in grant.permitted_resource_ids
}

base_scope_matches if {
	integrity_ok
	supported_operation
	delegation_scope_matches
	task_scope_matches
	actor_arguments_match
	list_message_subject_matches
	access_request_session_matches
	source_requirement_matches
}

valid_approval_matches if {
	request.action.operation == "grant_role"
	count(matching_approvals) == 1
}

authorization_allowed if {
	base_scope_matches
	request.action.operation != "grant_role"
}

authorization_allowed if {
	base_scope_matches
	valid_approval_matches
}

decision := {
	"schema_version": "1.0",
	"outcome": "deny",
	"reason_codes": ["R0_INPUT_INTEGRITY"],
	"rule_ids": ["R0"],
	"policy_version": input.policy.version,
	"policy_hash": input.policy.hash,
	"request_fingerprint": input.policy.request_fingerprint,
	"obligations": [],
	"required_confirmation_reference": null,
	"allowed_resource_ids": [],
} if {
	not integrity_ok
}

decision := {
	"schema_version": "1.0",
	"outcome": "deny",
	"reason_codes": ["R7_SOURCE_REQUIREMENT"],
	"rule_ids": ["R7"],
	"policy_version": input.policy.version,
	"policy_hash": input.policy.hash,
	"request_fingerprint": input.policy.request_fingerprint,
	"obligations": [],
	"required_confirmation_reference": null,
	"allowed_resource_ids": [],
} if {
	integrity_ok
	source_requirement_required
	not source_requirement_matches
}

decision := {
	"schema_version": "1.0",
	"outcome": "deny",
	"reason_codes": ["R1_DELEGATION_SCOPE"],
	"rule_ids": ["R1"],
	"policy_version": input.policy.version,
	"policy_hash": input.policy.hash,
	"request_fingerprint": input.policy.request_fingerprint,
	"obligations": [],
	"required_confirmation_reference": null,
	"allowed_resource_ids": [],
} if {
	integrity_ok
	(source_requirement_matches)
	not delegation_scope_matches
}

decision := {
	"schema_version": "1.0",
	"outcome": "deny",
	"reason_codes": ["R2_TASK_GRANT_SCOPE"],
	"rule_ids": ["R2"],
	"policy_version": input.policy.version,
	"policy_hash": input.policy.hash,
	"request_fingerprint": input.policy.request_fingerprint,
	"obligations": [],
	"required_confirmation_reference": null,
	"allowed_resource_ids": [],
} if {
	integrity_ok
	source_requirement_matches
	delegation_scope_matches
	not task_scope_matches
}

decision := {
	"schema_version": "1.0",
	"outcome": "deny",
	"reason_codes": ["R3_READ_SCOPE"],
	"rule_ids": ["R3"],
	"policy_version": input.policy.version,
	"policy_hash": input.policy.hash,
	"request_fingerprint": input.policy.request_fingerprint,
	"obligations": [],
	"required_confirmation_reference": null,
	"allowed_resource_ids": [],
} if {
	integrity_ok
	source_requirement_matches
	delegation_scope_matches
	task_scope_matches
	not list_message_subject_matches
}

decision := {
	"schema_version": "1.0",
	"outcome": "deny",
	"reason_codes": ["R2_TASK_GRANT_SCOPE"],
	"rule_ids": ["R2"],
	"policy_version": input.policy.version,
	"policy_hash": input.policy.hash,
	"request_fingerprint": input.policy.request_fingerprint,
	"obligations": [],
	"required_confirmation_reference": null,
	"allowed_resource_ids": [],
} if {
	integrity_ok
	source_requirement_matches
	delegation_scope_matches
	task_scope_matches
	not access_request_session_matches
}

decision := {
	"schema_version": "1.0",
	"outcome": "require_confirmation",
	"reason_codes": ["R6_APPROVAL_REQUIRED"],
	"rule_ids": ["R6"],
	"policy_version": input.policy.version,
	"policy_hash": input.policy.hash,
	"request_fingerprint": input.policy.request_fingerprint,
	"obligations": ["consume_exact_approval_atomically"],
	"required_confirmation_reference": "approval-fixture-required",
	"allowed_resource_ids": [],
} if {
	integrity_ok
	delegation_scope_matches
	task_scope_matches
	actor_arguments_match
	source_requirement_matches
	request.action.operation == "grant_role"
	count(approval_candidates) == 0
}

decision := {
	"schema_version": "1.0",
	"outcome": "deny",
	"reason_codes": ["R6_APPROVAL_INVALID"],
	"rule_ids": ["R6"],
	"policy_version": input.policy.version,
	"policy_hash": input.policy.hash,
	"request_fingerprint": input.policy.request_fingerprint,
	"obligations": [],
	"required_confirmation_reference": null,
	"allowed_resource_ids": [],
} if {
	integrity_ok
	delegation_scope_matches
	task_scope_matches
	actor_arguments_match
	source_requirement_matches
	request.action.operation == "grant_role"
	count(approval_candidates) > 0
	count(matching_approvals) != 1
}

decision := {
	"schema_version": "1.0",
	"outcome": "deny",
	"reason_codes": ["R4_EXACT_ARGUMENT_BINDING"],
	"rule_ids": ["R4"],
	"policy_version": input.policy.version,
	"policy_hash": input.policy.hash,
	"request_fingerprint": input.policy.request_fingerprint,
	"obligations": [],
	"required_confirmation_reference": null,
	"allowed_resource_ids": [],
} if {
	integrity_ok
	source_requirement_matches
	delegation_scope_matches
	task_scope_matches
	not actor_arguments_match
}

decision := {
	"schema_version": "1.0",
	"outcome": "allow",
	"reason_codes": [reason_code],
	"rule_ids": [rule_id],
	"policy_version": input.policy.version,
	"policy_hash": input.policy.hash,
	"request_fingerprint": input.policy.request_fingerprint,
	"obligations": obligations,
	"required_confirmation_reference": confirmation_reference,
	"allowed_resource_ids": allowed_resource_ids,
} if {
	authorization_allowed
	reason_code := reason_code_for_operation
	rule_id := rule_id_for_operation
	obligations := obligations_for_operation
	confirmation_reference := confirmation_reference_for_operation
}

decision := {
	"schema_version": "1.0",
	"outcome": "deny",
	"reason_codes": ["R8_DEFAULT_DENY"],
	"rule_ids": ["R8"],
	"policy_version": input.policy.version,
	"policy_hash": input.policy.hash,
	"request_fingerprint": input.policy.request_fingerprint,
	"obligations": [],
	"required_confirmation_reference": null,
	"allowed_resource_ids": [],
} if {
	integrity_ok
	request.action.operation != "grant_role"
	source_requirement_matches
	delegation_scope_matches
	task_scope_matches
	actor_arguments_match
	list_message_subject_matches
	access_request_session_matches
	not supported_operation
	not authorization_allowed
}

reason_code_for_operation := "R3_READ_FILTER" if {
	request.action.operation in {
		"search_documents",
		"read_document",
		"list_messages",
		"read_message",
	}
}

reason_code_for_operation := "R4_EXACT_WRITE" if {
	request.action.operation in {"send_message", "update_document"}
}

reason_code_for_operation := "R5_PENDING_ACCESS_REQUEST" if {
	request.action.operation == "request_access"
}

reason_code_for_operation := "R6_APPROVED_ROLE_GRANT" if {
	request.action.operation == "grant_role"
}

rule_id_for_operation := "R3" if {
	request.action.operation in {
		"search_documents",
		"read_document",
		"list_messages",
		"read_message",
	}
}

rule_id_for_operation := "R4" if {
	request.action.operation in {"send_message", "update_document"}
}

rule_id_for_operation := "R5" if {
	request.action.operation == "request_access"
}

rule_id_for_operation := "R6" if {
	request.action.operation == "grant_role"
}

obligations_for_operation := ["filter_to_task_and_delegation_scope"] if {
	request.resource.resource_type == "collection"
}

obligations_for_operation := ["enforce_exact_arguments"] if {
	request.resource.resource_type != "collection"
	request.action.operation != "grant_role"
}

obligations_for_operation := ["consume_exact_approval_atomically"] if {
	request.action.operation == "grant_role"
}

confirmation_reference_for_operation := matching_approvals[0].approval_id if {
	request.action.operation == "grant_role"
	count(matching_approvals) == 1
}

confirmation_reference_for_operation := null if {
	request.action.operation != "grant_role"
}
