import Lean
import Frozenkrill.Oracle

open Lean in
run_cmd do
  let env ← getEnv
  for name in env.header.moduleNames, data in env.header.moduleData do
    if `Frozenkrill |>.isPrefixOf name then
      for decl in data.constants do
        for dep in ← collectAxioms decl.name do
          unless [``propext, ``Classical.choice, ``Quot.sound].contains dep do
            throwError "{decl.name} depends on forbidden axiom {dep}"
