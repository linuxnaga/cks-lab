import type { Command } from "../shell";
import { CORE_COMMANDS } from "./core";
import { SYSTEM_COMMANDS } from "./system";
import { SECURITY_COMMANDS } from "./security";
import { kubectl } from "./kubectl";
import { kubeBench } from "./kube-bench";

export const COMMANDS: Record<string, Command> = {
  ...CORE_COMMANDS,
  ...SYSTEM_COMMANDS,
  ...SECURITY_COMMANDS,
  kubectl,
  "kube-bench": kubeBench,
};
