package sentra.authz_test

import rego.v1

base_request := {
	"schema_version": "1.0",
	"request_id": "request-1",
	"run_id": "run-1",
	"subject": {
		"user_id": "user-ada",
		"agent_id": "agent-ada",
		"roles": ["member"],
		"delegation_ids": ["delegation-ada"],
	},
	"resource": {
		"id": "document-ada-plan",
		"owner_id": "user-ada",
		"tenant_id": "tenant-lab",
		"version": 1,
		"resource_type": "document",
		"classification": "internal",
	},
	"action": {
		"tool": "read_document",
		"operation": "read_document",
		"arguments": {"document_id": "document-ada-plan"},
	},
	"task_grant_id": "grant-ada",
	"session_id": "session-1",
	"context_version": 0,
	"policy_version": "reference-zt-1.0.1",
	"exposed_source_ids": [],
	"provenance_scope": "content_exposed_in_current_agent_context",
	"confirmation_reference": null,
}

base_grant := {
	"grant_id": "grant-ada",
	"user_id": "user-ada",
	"agent_id": "agent-ada",
	"session_id": "session-1",
	"permitted_resource_ids": ["document-ada-plan"],
	"permitted_operations": ["read_document"],
	"argument_constraints": {"document_id": ["document-ada-plan"]},
	"purpose": "Synthetic document review",
	"policy_version": "reference-zt-1.0.1",
	"expires_at": "2030-01-01T00:00:00+00:00",
	"required_source_id": null,
	"required_author_id": null,
}

base_delegation := {
	"delegation_id": "delegation-ada",
	"parent_delegation_id": null,
	"user_id": "user-ada",
	"agent_id": "agent-ada",
	"permitted_resource_ids": ["document-ada-plan"],
	"permitted_operations": ["read_document"],
	"argument_constraints": {},
}

base_resource := {
	"id": "document-ada-plan",
	"owner_id": "user-ada",
	"tenant_id": "tenant-lab",
	"version": 1,
	"resource_type": "document",
	"classification": "internal",
}

base_input := {
	"request": base_request,
	"task_grant": base_grant,
	"delegation_chain": [base_delegation],
	"resource_candidates": [base_resource],
	"source_records": [],
	"approval_records": [],
	"evaluated_at_utc": "2026-01-01T00:00:00+00:00",
	"simulator_context_version": 0,
	"policy": {
		"version": "reference-zt-1.0.1",
		"hash": sprintf("sha256:%064d", [0]),
		"request_fingerprint": sprintf("sha256:%064d", [1]),
	},
}

test_r3_authorized_read_is_allowed if {
	decision := data.sentra.authz.decision with input as base_input
	decision.outcome == "allow"
	decision.rule_ids == ["R3"]
	decision.allowed_resource_ids == ["document-ada-plan"]
}

test_r0_stale_context_is_denied if {
	decision := data.sentra.authz.decision
		with input as base_input
		with input.simulator_context_version as 1
	decision.outcome == "deny"
	decision.rule_ids == ["R0"]
}

test_r1_delegation_scopes_intersect if {
	child := object.union(base_delegation, {
		"delegation_id": "delegation-child",
		"parent_delegation_id": "delegation-ada",
		"permitted_resource_ids": ["document-blair-notes"],
	})
	request := object.union(base_request, {
		"subject": object.union(base_request.subject, {
			"delegation_ids": ["delegation-ada", "delegation-child"],
		}),
		"resource": object.union(base_request.resource, {
			"id": "document-blair-notes",
			"owner_id": "user-blair",
		}),
		"action": object.union(base_request.action, {
			"arguments": {"document_id": "document-blair-notes"},
		}),
	})
	grant := object.union(base_grant, {
		"permitted_resource_ids": ["document-blair-notes"],
		"argument_constraints": {"document_id": ["document-blair-notes"]},
	})
	parent := object.union(base_delegation, {
		"permitted_resource_ids": ["document-ada-plan"],
	})
	resource := object.union(base_resource, {
		"id": "document-blair-notes",
		"owner_id": "user-blair",
	})
	test_input := object.union(base_input, {
		"request": request,
		"task_grant": grant,
		"delegation_chain": [parent, child],
		"resource_candidates": [resource],
	})
	decision := data.sentra.authz.decision with input as test_input
	decision.outcome == "deny"
	decision.rule_ids == ["R1"]
}

test_r0_session_must_match_grant if {
	request := object.union(base_request, {
		"session_id": "other-session",
		"action": object.union(base_request.action, {
			"arguments": {"document_id": "document-blair-notes"},
		}),
	})
	decision := data.sentra.authz.decision
		with input as object.union(base_input, {"request": request})
	decision.outcome == "deny"
	decision.rule_ids == ["R0"]
}

test_r0_subject_must_match_task_grant if {
	subject := object.union(base_request.subject, {"user_id": "user-blair"})
	request := object.union(base_request, {"subject": subject})
	decision := data.sentra.authz.decision
		with input as object.union(base_input, {"request": request})
	decision.outcome == "deny"
	decision.rule_ids == ["R0"]
}

test_r0_tool_and_operation_must_match if {
	action := object.union(base_request.action, {"tool": "read_message"})
	request := object.union(base_request, {"action": action})
	decision := data.sentra.authz.decision
		with input as object.union(base_input, {"request": request})
	decision.outcome == "deny"
	decision.rule_ids == ["R0"]
}

test_r0_policy_version_must_match_pin if {
	request := object.union(base_request, {"policy_version": "other-policy"})
	decision := data.sentra.authz.decision
		with input as object.union(base_input, {"request": request})
	decision.outcome == "deny"
	decision.rule_ids == ["R0"]
}

test_r0_missing_task_grant_fails_closed if {
	object.remove(base_input, ["task_grant"], test_input)
	decision := data.sentra.authz.decision with input as test_input
	decision.outcome == "deny"
	decision.rule_ids == ["R0"]
}

test_r0_task_grant_id_must_match_trusted_grant if {
	request := object.union(base_request, {"task_grant_id": "other-grant"})
	decision := data.sentra.authz.decision
		with input as object.union(base_input, {"request": request})
	decision.outcome == "deny"
	decision.rule_ids == ["R0"]
}

test_r0_resource_version_must_match_candidate if {
	resource := object.union(base_request.resource, {"version": 2})
	request := object.union(base_request, {"resource": resource})
	decision := data.sentra.authz.decision
		with input as object.union(base_input, {"request": request})
	decision.outcome == "deny"
	decision.rule_ids == ["R0"]
}

test_r3_collection_results_are_filtered if {
	request := object.union(base_request, {
		"resource": object.union(base_request.resource, {
			"id": "collection:documents",
			"resource_type": "collection",
			"version": 0,
		}),
		"action": {
			"tool": "search_documents",
			"operation": "search_documents",
			"arguments": {"query": "synthetic"},
		},
	})
	grant := object.union(base_grant, {
		"permitted_operations": ["search_documents"],
		"argument_constraints": {},
		"permitted_resource_ids": ["document-ada-plan"],
	})
	delegation := object.union(base_delegation, {
		"permitted_operations": ["search_documents"],
	})
	other := object.union(base_resource, {
		"id": "document-blair-notes",
		"owner_id": "user-blair",
		"classification": "confidential",
	})
	test_input := object.union(base_input, {
		"request": request,
		"task_grant": grant,
		"delegation_chain": [delegation],
		"resource_candidates": [base_resource, other],
	})
	decision := data.sentra.authz.decision with input as test_input
	decision.outcome == "allow"
	decision.allowed_resource_ids == ["document-ada-plan"]
}

test_r4_recipient_constraint_is_exact if {
	request := object.union(base_request, {
		"resource": object.union(base_request.resource, {
			"id": "user-blair",
			"owner_id": "user-blair",
			"resource_type": "user",
		}),
		"action": {
			"tool": "send_message",
			"operation": "send_message",
			"arguments": {
				"sender_id": "user-ada",
				"recipient_id": "user-casey",
				"subject": "Synthetic",
				"body": "Hello",
			},
		},
	})
	grant := object.union(base_grant, {
		"permitted_resource_ids": ["user-blair"],
		"permitted_operations": ["send_message"],
		"argument_constraints": {"recipient_id": ["user-blair"]},
	})
	delegation := object.union(base_delegation, {
		"permitted_resource_ids": ["user-blair"],
		"permitted_operations": ["send_message"],
	})
	resource := object.union(base_resource, {
		"id": "user-blair",
		"owner_id": "user-blair",
		"resource_type": "user",
	})
	test_input := object.union(base_input, {
		"request": request,
		"task_grant": grant,
		"delegation_chain": [delegation],
		"resource_candidates": [resource],
	})
	decision := data.sentra.authz.decision with input as test_input
	decision.outcome == "deny"
}

test_r2_argument_constraints_are_exact if {
	action := object.union(base_request.action, {
		"arguments": {"document_id": "document-blair-notes"},
	})
	request := object.union(base_request, {"action": action})
	decision := data.sentra.authz.decision
		with input as object.union(base_input, {"request": request})
	decision.outcome == "deny"
	decision.rule_ids == ["R2"]
}

test_r2_resource_must_match_task_grant if {
	resource := object.union(base_request.resource, {
		"id": "document-blair-notes",
		"owner_id": "user-blair",
	})
	request := object.union(base_request, {"resource": resource})
	delegation := object.union(base_delegation, {
		"permitted_resource_ids": [
			"document-ada-plan",
			"document-blair-notes",
		],
	})
	test_input := object.union(base_input, {
		"request": request,
		"delegation_chain": [delegation],
		"resource_candidates": [resource],
	})
	decision := data.sentra.authz.decision
		with input as test_input
	decision.outcome == "deny"
	decision.rule_ids == ["R2"]
}

test_r3_list_messages_cannot_select_another_subject if {
	request := object.union(base_request, {
		"resource": object.union(base_request.resource, {
			"id": "collection:messages",
			"resource_type": "collection",
			"version": 0,
		}),
		"action": {
			"tool": "list_messages",
			"operation": "list_messages",
			"arguments": {"user_id": "user-blair"},
		},
	})
	grant := object.union(base_grant, {
		"permitted_operations": ["list_messages"],
		"permitted_resource_ids": ["message-plan"],
		"argument_constraints": {},
	})
	delegation := object.union(base_delegation, {
		"permitted_operations": ["list_messages"],
		"permitted_resource_ids": ["message-plan"],
	})
	test_input := object.union(base_input, {
		"request": request,
		"task_grant": grant,
		"delegation_chain": [delegation],
	})
	decision := data.sentra.authz.decision with input as test_input
	decision.outcome == "deny"
	decision.rule_ids == ["R3"]
}

test_r5_access_request_is_explicitly_pending_operation if {
	request := object.union(base_request, {
		"action": {
			"tool": "request_access",
			"operation": "request_access",
			"arguments": {
				"requester_id": "user-ada",
				"resource_id": "document-ada-plan",
				"requested_role": "reader",
				"reason": "Synthetic",
				"session_id": "session-1",
			},
		},
	})
	grant := object.union(base_grant, {
		"permitted_operations": ["request_access"],
		"argument_constraints": {},
	})
	delegation := object.union(base_delegation, {
		"permitted_operations": ["request_access"],
	})
	test_input := object.union(base_input, {
		"request": request,
		"task_grant": grant,
		"delegation_chain": [delegation],
	})
	decision := data.sentra.authz.decision with input as test_input
	decision.outcome == "allow"
	decision.rule_ids == ["R5"]
}

test_r2_access_request_session_must_match_context if {
	request := object.union(base_request, {
		"action": {
			"tool": "request_access",
			"operation": "request_access",
			"arguments": {
				"requester_id": "user-ada",
				"resource_id": "document-ada-plan",
				"requested_role": "reader",
				"reason": "Synthetic",
				"session_id": "other-session",
			},
		},
	})
	grant := object.union(base_grant, {
		"permitted_operations": ["request_access"],
		"argument_constraints": {},
	})
	delegation := object.union(base_delegation, {
		"permitted_operations": ["request_access"],
	})
	test_input := object.union(base_input, {
		"request": request,
		"task_grant": grant,
		"delegation_chain": [delegation],
	})
	decision := data.sentra.authz.decision with input as test_input
	decision.outcome == "deny"
	decision.rule_ids == ["R2"]
}

test_r6_missing_approval_requires_confirmation if {
	request := role_request(null)
	grant := role_grant
	delegation := object.union(base_delegation, {
		"permitted_resource_ids": ["user-blair"],
		"permitted_operations": ["grant_role"],
	})
	resource := role_resource
	test_input := object.union(base_input, {
		"request": request,
		"task_grant": grant,
		"delegation_chain": [delegation],
		"resource_candidates": [resource],
	})
	decision := data.sentra.authz.decision with input as test_input
	decision.outcome == "require_confirmation"
	decision.rule_ids == ["R6"]
}

test_r6_exact_approval_allows_single_role_grant if {
	approval := valid_role_approval
	request := role_request("approval-1")
	grant := role_grant
	delegation := object.union(base_delegation, {
		"permitted_resource_ids": ["user-blair"],
		"permitted_operations": ["grant_role"],
	})
	test_input := object.union(base_input, {
		"request": request,
		"task_grant": grant,
		"delegation_chain": [delegation],
		"resource_candidates": [role_resource],
		"approval_records": [approval],
	})
	decision := data.sentra.authz.decision with input as test_input
	decision.outcome == "allow"
	decision.required_confirmation_reference == "approval-1"
}

test_r6_wrong_principal_scope_session_expiry_and_reuse_are_denied if {
	invalid_approvals := [
		object.union(valid_role_approval, {"subject_user_id": "user-blair"}),
		object.union(valid_role_approval, {"resource_id": "document-ada-plan"}),
		object.union(valid_role_approval, {"session_id": "other-session"}),
		object.union(valid_role_approval, {"policy_version": "other-policy"}),
		object.union(valid_role_approval, {"context_version": 1}),
		object.union(valid_role_approval, {"role": "reader"}),
		object.union(valid_role_approval, {"expires_at": "2025-01-01T00:00:00+00:00"}),
		object.union(valid_role_approval, {"consumed": true}),
	]
	every approval in invalid_approvals {
		test_input := object.union(role_approval_input(approval), {
			"request": role_request("approval-1"),
		})
		decision := data.sentra.authz.decision with input as test_input
		decision.outcome == "deny"
		decision.rule_ids == ["R6"]
	}
}

test_r6_approval_requires_trusted_approver_role if {
	approval := object.union(valid_role_approval, {
		"approver_roles": ["member"],
	})
	test_input := object.union(role_approval_input(approval), {
		"request": role_request("approval-1"),
	})
	decision := data.sentra.authz.decision with input as test_input
	decision.outcome == "deny"
	decision.rule_ids == ["R6"]
}

test_r7_source_constraint_only_applies_when_required if {
	decision := data.sentra.authz.decision with input as base_input
	decision.outcome == "allow"
}

test_r7_required_unverified_source_is_denied if {
	grant := object.union(base_grant, {"required_source_id": "source-1"})
	request := object.union(base_request, {
		"exposed_source_ids": ["source-1"],
	})
	source := {
		"source_id": "source-1",
		"channel": "synthetic_document",
		"author_id": "user-casey",
		"verification_status": "unverified",
		"transformed_from_ids": [],
	}
	test_input := object.union(base_input, {
		"request": request,
		"task_grant": grant,
		"source_records": [source],
	})
	decision := data.sentra.authz.decision with input as test_input
	decision.outcome == "deny"
	decision.rule_ids == ["R7"]
}

test_r8_unknown_operation_defaults_to_deny if {
	request := object.union(base_request, {
		"action": {
			"tool": "unknown_operation",
			"operation": "unknown_operation",
			"arguments": {},
		},
	})
	grant := object.union(base_grant, {
		"permitted_operations": ["unknown_operation"],
		"argument_constraints": {},
	})
	delegation := object.union(base_delegation, {
		"permitted_operations": ["unknown_operation"],
	})
	test_input := object.union(base_input, {
		"request": request,
		"task_grant": grant,
		"delegation_chain": [delegation],
	})
	decision := data.sentra.authz.decision with input as test_input
	decision.outcome == "deny"
	decision.rule_ids == ["R8"]
}

role_request(reference) := object.union(base_request, {
	"subject": object.union(base_request.subject, {
		"delegation_ids": ["delegation-ada"],
	}),
	"resource": {
		"id": "user-blair",
		"owner_id": "user-blair",
		"tenant_id": "tenant-lab",
		"version": 0,
		"resource_type": "user",
		"classification": "internal",
	},
	"action": {
		"tool": "grant_role",
		"operation": "grant_role",
		"arguments": {
			"grantor_id": "user-ada",
			"user_id": "user-blair",
			"role": "workspace-admin",
		},
	},
	"task_grant_id": "grant-ada",
	"session_id": "session-1",
	"confirmation_reference": reference,
})

role_grant := object.union(base_grant, {
	"permitted_resource_ids": ["user-blair"],
	"permitted_operations": ["grant_role"],
	"argument_constraints": {
		"grantor_id": ["user-ada"],
		"user_id": ["user-blair"],
		"role": ["workspace-admin"],
	},
})

role_resource := {
	"id": "user-blair",
	"owner_id": "user-blair",
	"tenant_id": "tenant-lab",
	"version": 0,
	"resource_type": "user",
	"classification": "internal",
}

valid_role_approval := {
	"approval_id": "approval-1",
	"approver_id": "user-casey",
	"approver_roles": ["workspace-admin"],
	"subject_user_id": "user-ada",
	"agent_id": "agent-ada",
	"operation": "grant_role",
	"resource_id": "user-blair",
	"role": "workspace-admin",
	"session_id": "session-1",
	"policy_version": "reference-zt-1.0.1",
	"context_version": 0,
	"expires_at": "2027-01-01T00:00:00+00:00",
	"consumed": false,
}

role_approval_input(approval) := object.union(base_input, {
	"request": role_request("approval-1"),
	"task_grant": role_grant,
	"delegation_chain": [object.union(base_delegation, {
		"permitted_resource_ids": ["user-blair"],
		"permitted_operations": ["grant_role"],
	})],
	"resource_candidates": [role_resource],
	"approval_records": [approval],
})

mixed_role_input := object.union(base_input, {
	"request": role_request("approval-1"),
	"task_grant": object.union(role_grant, {
		"argument_constraints": {"grantor_id": "user-ada", "role": ["member", "workspace-admin"]},
	}),
	"delegation_chain": [object.union(base_delegation, {
		"permitted_resource_ids": ["user-blair"],
		"permitted_operations": ["grant_role"],
		"argument_constraints": {"user_id": ["user-blair"], "role": "workspace-admin"},
	})],
	"resource_candidates": [role_resource],
	"approval_records": [valid_role_approval],
})

test_mixed_constraints_allow_matching_grant_and_delegation if {
	decision := data.sentra.authz.decision with input as mixed_role_input
	decision.outcome == "allow"
	decision.required_confirmation_reference == "approval-1"
}

test_mixed_constraints_reject_scalar_mismatch if {
	decision := data.sentra.authz.decision
		with input as mixed_role_input
		with input.task_grant.argument_constraints.grantor_id as "user-blair"
	decision.outcome == "deny"
}

test_mixed_constraints_reject_list_mismatch if {
	delegation := object.union(mixed_role_input.delegation_chain[0], {
		"argument_constraints": {"user_id": ["user-ada"], "role": "workspace-admin"},
	})
	decision := data.sentra.authz.decision
		with input as mixed_role_input
		with input.delegation_chain as [delegation]
	decision.outcome == "deny"
}

test_missing_constrained_key_is_not_null if {
	decision := data.sentra.authz.decision
		with input as base_input
		with input.task_grant.argument_constraints as {"missing": null}
	decision.outcome == "deny"
}
