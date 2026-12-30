import { describe, expect, test } from "bun:test";
import { Glob } from "bun";
import { dictionaries, type Key, translate } from "./i18n.ts";

const keys = Object.keys(dictionaries.tr) as Key[];
const holes = (text: string) => [...text.matchAll(/\{(\w+)\}/g)].map((m) => m[1]).sort();
const forms = (text: string) => text.split("|");

describe("dictionary", () => {
  test("both languages say everything, with the same values", () => {
    expect(Object.keys(dictionaries.en).sort()).toEqual([...keys].sort());
    for (const key of keys) {
      const [tr, en] = [dictionaries.tr[key], dictionaries.en[key]];
      expect(tr.trim(), key).not.toBe("");
      expect(en.trim(), key).not.toBe("");
      for (const form of [...forms(tr), ...forms(en)]) expect(holes(form), key).toEqual(holes(forms(tr)[0] ?? ""));
    }
  });

  test("no text is left behind that nobody shows", async () => {
    let source = "";
    for await (const file of new Glob("**/*.{ts,tsx}").scan(import.meta.dir)) {
      if (file !== "i18n.ts" && !file.endsWith(".test.ts"))
        source += await Bun.file(`${import.meta.dir}/${file}`).text();
    }
    // Keys such as `mode.${mode}` are built at run time.
    const built = [...source.matchAll(/`([a-z_.]+\.)\$\{/g)].map((m) => m[1] as string);
    const unused = keys.filter(
      (key) => !source.includes(`"${key}"`) && !built.some((prefix) => key.startsWith(prefix)),
    );
    expect(unused).toEqual([]);
  });

  test("values are filled in, unknown ones stay visible", () => {
    expect(translate("tr", "home.one", { names: "Ada" })).toBe("Ada evde.");
    expect(translate("en", "home.one", { names: "Ada" })).toBe("Ada is home.");
    expect(translate("en", "home.one", {})).toContain("{names}");
    expect(translate("en", "why.more", { n: 1 })).toBe("1 more piece of evidence");
    expect(translate("en", "why.more", { n: "12" })).toBe("12 more pieces of evidence");
    expect(translate("tr", "why.more", { n: 1 })).toBe("1 kanıt daha");
  });
});
