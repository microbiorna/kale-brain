import { useEffect, useMemo, useState } from "react";
import { api } from "./api/client.ts";
import { connect, disconnect, useKale } from "./api/store.ts";
import type { Lang } from "./api/types.ts";
import { type Key, LanguageContext, makeLanguage, useLang } from "./i18n.ts";
import { activeIncidents } from "./lib/describe.ts";
import { useFormat } from "./lib/format.ts";
import { useRemembered } from "./lib/hooks.ts";
import { Link, type Route, useRoute } from "./lib/router.tsx";
import { KillSwitch } from "./parts/HouseControls.tsx";
import { KaleMark, SeverityMark } from "./parts/icons.tsx";
import { Notices } from "./parts/Notices.tsx";
import { Devices } from "./views/Devices.tsx";
import { Incidents } from "./views/Incidents.tsx";
import { Ledger } from "./views/Ledger.tsx";
import { SignIn } from "./views/SignIn.tsx";
import { Vault } from "./views/Vault.tsx";
import { Watch } from "./views/Watch.tsx";

const SECTIONS: { key: Key; to: Route }[] = [
  { key: "nav.watch", to: { view: "watch", device: null, incident: null } },
  { key: "nav.incidents", to: { view: "incidents", id: null } },
  { key: "nav.devices", to: { view: "devices", id: null } },
  { key: "nav.vault", to: { view: "vault", id: null } },
  { key: "nav.ledger", to: { view: "ledger" } },
];

const isLang = (value: unknown): value is Lang => value === "tr" || value === "en";

function LanguageSwitch() {
  const { lang, t, setLang } = useLang();
  const other = lang === "tr" ? "en" : "tr";
  return (
    <button
      type="button"
      className="button button-quiet language"
      lang={other}
      title={t("lang.switch")}
      onClick={() => setLang(other)}
    >
      {other.toLocaleUpperCase("en")}
      <span className="unseen">{t("lang.switch")}</span>
    </button>
  );
}

function TopBar({ route, canLeave, onLeave }: { route: Route; canLeave: boolean; onLeave: () => void }) {
  const { t } = useLang();
  const format = useFormat();
  const house = useKale((s) => s.house);
  const urgent = house ? activeIncidents(house.incidents) : [];
  return (
    <header className="top">
      <Link to={{ view: "watch", device: null, incident: null }} className="brand">
        <KaleMark />
        Kale
      </Link>
      <nav className="sections" aria-label={t("nav.label")}>
        {SECTIONS.map(({ key, to }) => (
          <Link key={key} to={to} aria-current={route.view === to.view ? "page" : undefined}>
            {t(key)}
            {to.view === "incidents" && urgent[0] && (
              <span className="sections-count">
                <SeverityMark severity={urgent[0].severity} size={12} />
                {urgent.length}
              </span>
            )}
          </Link>
        ))}
      </nav>
      {house && (
        <div className="top-side">
          {house.demo && <span className="demo">{t("demo.badge")}</span>}
          <time className="clock" dateTime={new Date(house.now).toISOString()} title={format.full(house.now)}>
            {format.seconds(house.now)}
          </time>
          <KillSwitch />
          <LanguageSwitch />
          {canLeave && (
            <button type="button" className="button button-quiet" onClick={onLeave}>
              {t("signout")}
            </button>
          )}
        </div>
      )}
    </header>
  );
}

function View({ route }: { route: Route }) {
  switch (route.view) {
    case "watch":
      return <Watch route={route} />;
    case "incidents":
      return <Incidents id={route.id} />;
    case "devices":
      return <Devices id={route.id} />;
    case "vault":
      return <Vault id={route.id} />;
    case "ledger":
      return <Ledger />;
  }
}

/** Reads the token from an address like /#token=… and removes it from the address bar and history. */
function takeToken(): string | null {
  const found = /^#token=([^&]+)/.exec(window.location.hash);
  if (!found?.[1]) return null;
  window.history.replaceState(null, "", window.location.pathname + window.location.search);
  return decodeURIComponent(found[1]);
}

function Shell() {
  const { t, pick } = useLang();
  const route = useRoute();
  const connection = useKale((s) => s.connection);
  const known = useKale((s) => s.house !== null);
  const loudest = useKale((s) => (s.house ? activeIncidents(s.house.incidents)[0] : undefined));
  const [secured, setSecured] = useState(false);
  const [slow, setSlow] = useState(false);

  useEffect(() => {
    const begin = async () => {
      const token = takeToken();
      if (token) await api.signIn(token).catch(() => undefined);
      const health = await api.health().catch(() => null);
      setSecured(health?.auth_required === true);
      if (health?.auth_required && !health.signed_in) disconnect();
      else connect();
    };
    begin();
    // The printed link, pasted into a tab that is open already, changes only the end of the address.
    const again = () => {
      if (window.location.hash.startsWith("#token=")) begin();
    };
    window.addEventListener("hashchange", again);
    return () => window.removeEventListener("hashchange", again);
  }, []);

  // A lost connection may mean the session has ended. Then waiting does not help.
  useEffect(() => {
    if (connection !== "lost") return;
    const check = () =>
      api.health().then(
        (health) => {
          if (health.auth_required && !health.signed_in) disconnect();
        },
        () => undefined,
      );
    const timer = setInterval(check, 3000);
    return () => clearInterval(timer);
  }, [connection]);

  useEffect(() => {
    if (known) return;
    const timer = setTimeout(() => setSlow(true), 4000);
    return () => clearTimeout(timer);
  }, [known]);

  const alarm = loudest ? pick(loudest.title) : null;
  useEffect(() => {
    document.title = alarm ? `! ${alarm}` : "Kale";
  }, [alarm]);

  if (connection === "signed_out") {
    return (
      <>
        <SignIn onDone={connect} />
        <div className="gate-language">
          <LanguageSwitch />
        </div>
      </>
    );
  }
  if (!known) {
    return (
      <main className="gate" aria-busy="true">
        <KaleMark size={56} />
        <p>{t(slow ? "connection.slow" : "connection.connecting")}</p>
      </main>
    );
  }
  const leave = async () => {
    await api.signOut().catch(() => undefined);
    disconnect();
  };
  return (
    <div className="shell" data-threat={loudest?.severity}>
      <TopBar route={route} canLeave={secured} onLeave={leave} />
      {connection === "lost" && (
        <p className="lost" role="alert">
          {t("connection.lost")}
        </p>
      )}
      <main className={`main main-${route.view}`}>
        <View route={route} />
      </main>
      <Notices />
    </div>
  );
}

export function App() {
  const [lang, setLang] = useRemembered<Lang>("lang", "tr", isLang);
  const language = useMemo(() => makeLanguage(lang, setLang), [lang, setLang]);
  useEffect(() => {
    document.documentElement.lang = lang;
  }, [lang]);
  return (
    <LanguageContext value={language}>
      <Shell />
    </LanguageContext>
  );
}
