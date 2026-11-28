import { describe, expect, test } from "vitest";
import { MockRuntime } from "@/lib/runtime/runtime";

const run = (rt: MockRuntime, cmd: string) => rt.exec(cmd).output;

describe("shell", () => {
  test("single-line for loop with globs", () => {
    const rt = MockRuntime.fromSetup({ files: [{ path: "/opt/x/a.txt", content: "A\n" }, { path: "/opt/x/b.txt", content: "B\n" }] });
    expect(run(rt, "for f in /opt/x/*.txt; do cat $f; done")).toBe("A\nB\n");
    expect(run(rt, "for n in one two; do echo item-$n; done; echo end")).toBe("item-one\nitem-two\nend\n");
  });

  test("multi-line for loop", () => {
    const rt = MockRuntime.fromSetup({});
    expect(rt.needsContinuation("for n in 1 2\ndo")).toBe(true);
    expect(run(rt, "for n in 1 2\ndo\necho n=$n\ndone")).toBe("n=1\nn=2\n");
  });

  test("unquoted heredocs expand variables and command substitution, quoted ones do not", () => {
    const rt = MockRuntime.fromSetup({ files: [{ path: "/opt/key", content: "s3cr3t\n" }] });
    run(rt, "export NAME=web");
    run(rt, "cat <<EOF > /tmp/a\nname: $NAME\nkey: $(cat /opt/key)\nEOF");
    expect(run(rt, "cat /tmp/a")).toBe("name: web\nkey: s3cr3t\n");
    run(rt, "cat <<'EOF' > /tmp/b\nname: $NAME\nEOF");
    expect(run(rt, "cat /tmp/b")).toBe("name: $NAME\n");
  });

  test("nslookup resolves external names from a pod", () => {
    const rt = MockRuntime.fromSetup({ resources: ["apiVersion: v1\nkind: Pod\nmetadata:\n  name: t\n  namespace: default\nspec:\n  containers:\n  - name: t\n    image: busybox:1.36\n"] });
    expect(run(rt, "kubectl exec t -- nslookup github.com")).toContain("140.82.121.4");
  });
});
