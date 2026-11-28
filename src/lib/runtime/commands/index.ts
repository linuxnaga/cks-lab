import type { Command } from "../shell";
import { CORE_COMMANDS } from "./core";
import { SYSTEM_COMMANDS } from "./system";
import { SECURITY_COMMANDS } from "./security";
import { kubectl } from "./kubectl";
import { kubeBench } from "./kube-bench";
import { PACKAGE_COMMANDS } from "./packages";
import { HOST_COMMANDS } from "./host";

export const COMMANDS: Record<string, Command> = {
  ...CORE_COMMANDS,
  ...SYSTEM_COMMANDS,
  ...SECURITY_COMMANDS,
  ...PACKAGE_COMMANDS,
  ...HOST_COMMANDS,
  kubectl,
  "kube-bench": kubeBench,
};
