# Credo's own defaults, which this file is merged into, with one exception
# (the other parameters of that check are the defaults, they have to be repeated).
%{
  configs: [
    %{
      name: "default",
      checks: %{
        extra: [
          # Written by core's generator with full module names on purpose: an alias would
          # change what a module name inside its literals resolves to.
          {Credo.Check.Design.AliasUsage,
           priority: :low,
           if_nested_deeper_than: 2,
           if_called_more_often_than: 0,
           files: %{excluded: ["lib/phoenix_kit_auth_smartid/expected_schema.ex"]}}
        ]
      }
    }
  ]
}
