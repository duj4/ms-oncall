package organization

// CurrentEscalationStepStaffingQuery resolves a step's current targets. Callers starting from a
// Service must also verify that it and the actual policy share an Organization.
// The first argument is the current roster of each relevant schedule, keyed by
// schedule ID. An active materialized Schedule row also needs a current source.
const CurrentEscalationStepStaffingQuery = `
	select distinct step.id as step_id, coalesce(act.user_id, part.user_id, sched.user_id) as user_id
	from escalation_policy_steps step
	join escalation_policies ep on ep.id = step.escalation_policy_id
	join escalation_policy_actions act on act.escalation_policy_step_id = step.id
	left join rotations rot on rot.id = act.rotation_id and rot.organization_id = ep.organization_id
	left join rotation_state rState on rState.rotation_id = rot.id
	left join rotation_participants part on part.id = rState.rotation_participant_id and part.rotation_id = rot.id
	left join schedules target_schedule on target_schedule.id = act.schedule_id and target_schedule.organization_id = ep.organization_id
	left join schedule_on_call_users sched on sched.schedule_id = target_schedule.id and sched.end_time isnull
		and ($1::jsonb -> target_schedule.id::text) ? sched.user_id::text
	join (` + CurrentUserOrganizationsQuery + `) affiliation on
		affiliation.id = coalesce(act.user_id, part.user_id, sched.user_id) and affiliation.effective_organization_id = ep.organization_id
`
