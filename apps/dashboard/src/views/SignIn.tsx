import { type FormEvent, useState } from "react";
import { ApiError, api } from "../api/client.ts";
import { useLang } from "../i18n.ts";
import { KaleMark } from "../parts/icons.tsx";

export function SignIn({ onDone }: { onDone: () => void }) {
  const { t } = useLang();
  const [token, setToken] = useState("");
  const [problem, setProblem] = useState<"wrong" | "wait" | "unreachable" | null>(null);
  const [busy, setBusy] = useState(false);
  const submit = async (event: FormEvent) => {
    event.preventDefault();
    setBusy(true);
    setProblem(null);
    try {
      await api.signIn(token.trim());
      onDone();
    } catch (error) {
      const status = error instanceof ApiError ? error.status : 0;
      setProblem(status === 401 ? "wrong" : status === 429 ? "wait" : "unreachable");
      setBusy(false);
    }
  };
  return (
    <main className="gate">
      <form onSubmit={submit}>
        <KaleMark size={56} />
        <h1>{t("signin.title")}</h1>
        <p>{t("signin.body")}</p>
        <pre>docker exec kale-brain kaled token</pre>
        <p>{t("signin.no_docker")}</p>
        <label>
          {t("signin.token")}
          <input
            type="password"
            autoComplete="current-password"
            required
            value={token}
            aria-invalid={problem !== null}
            aria-describedby="signin-problem"
            onChange={(event) => setToken(event.target.value)}
          />
        </label>
        <p id="signin-problem" role="alert" className="gate-problem">
          {problem && t(`signin.${problem}`)}
        </p>
        <button type="submit" className="button button-strong" disabled={busy}>
          {t("signin.submit")}
        </button>
      </form>
    </main>
  );
}
