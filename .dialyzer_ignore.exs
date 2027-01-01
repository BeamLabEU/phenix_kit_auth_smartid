# Dialyzer warnings that are artefacts of a dependency's opaque types rather
# than defects here. Keep this list short and justified, scoped to one file and
# one warning type each, so real issues elsewhere still surface.
[
  # Core's `Scope` holds its permissions in a MapSet, which is @opaque. Built by
  # `Scope.for_user/2` and handed straight to another function of `Scope`, it is
  # read as a call with a non-opaque term, although no code here looks inside.
  {"lib/phoenix_kit_auth_smartid/admin.ex", :call_without_opaque},
  {"lib/phoenix_kit_auth_smartid/policy.ex", :call_without_opaque}
]
