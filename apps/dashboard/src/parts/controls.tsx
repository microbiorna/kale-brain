import { type KeyboardEvent, type ReactNode, useCallback, useEffect, useId, useRef, useState } from "react";

interface Choice<T extends string> {
  value: T;
  label: string;
}

/** A few exclusive choices side by side. Radio buttons underneath, so keyboards and readers know them. */
export function Segmented<T extends string>(props: {
  label: string;
  hideLabel?: boolean;
  value: T;
  choices: Choice<T>[];
  onChange: (value: T) => void;
}) {
  const name = useId();
  // The choice shows at once and holds until the service has caught up, so that a late answer to
  // an earlier click cannot undo a newer one. After that, what is shown is what is true.
  const [wish, setWish] = useState<{ value: T } | null>(null);
  useEffect(() => {
    if (!wish) return;
    const timer = setTimeout(() => setWish(null), 1500);
    return () => clearTimeout(timer);
  }, [wish]);
  const shown = wish ? wish.value : props.value;
  return (
    <fieldset className="segmented">
      <legend className={props.hideLabel ? "unseen" : undefined}>{props.label}</legend>
      <div className="segmented-row">
        {props.choices.map((choice) => (
          <label key={choice.value}>
            <input
              type="radio"
              name={name}
              value={choice.value}
              checked={choice.value === shown}
              onChange={() => {
                setWish({ value: choice.value });
                props.onChange(choice.value);
              }}
            />
            <span>{choice.label}</span>
          </label>
        ))}
      </div>
    </fieldset>
  );
}

const HOLD_MS = 900;

/**
 * A button for things that must not happen by accident: it has to be held down. With the keyboard,
 * a second press within a few seconds confirms.
 */
export function HoldButton(props: {
  className?: string;
  children: ReactNode;
  hint: string;
  confirm: string;
  onDone: () => void;
}) {
  const [phase, setPhase] = useState<"idle" | "holding" | "asking">("idle");
  const timer = useRef<ReturnType<typeof setTimeout>>(undefined);
  const hint = useId();
  const { onDone } = props;
  useEffect(() => () => clearTimeout(timer.current), []);

  const begin = () => {
    clearTimeout(timer.current);
    setPhase("holding");
    timer.current = setTimeout(() => {
      setPhase("idle");
      onDone();
    }, HOLD_MS);
  };
  const ask = useCallback(() => {
    clearTimeout(timer.current);
    setPhase("asking");
    timer.current = setTimeout(() => setPhase("idle"), 4000);
  }, []);
  const release = () => {
    if (phase === "holding") ask();
  };
  const press = (event: KeyboardEvent) => {
    if ((event.key !== "Enter" && event.key !== " ") || event.repeat) return;
    event.preventDefault();
    if (phase === "asking") {
      clearTimeout(timer.current);
      setPhase("idle");
      onDone();
    } else ask();
  };

  return (
    <span className="hold">
      <button
        type="button"
        className={`hold-button ${props.className ?? ""}`}
        data-phase={phase}
        aria-describedby={hint}
        onPointerDown={(event) => {
          if (event.button !== 0) return;
          event.currentTarget.setPointerCapture(event.pointerId);
          begin();
        }}
        onPointerUp={release}
        onPointerCancel={release}
        onKeyDown={press}
        onContextMenu={(event) => event.preventDefault()}
      >
        {props.children}
      </button>
      <span id={hint} role="status" className="hold-hint" data-shown={phase === "asking" || undefined}>
        {phase === "asking" ? props.confirm : props.hint}
      </span>
    </span>
  );
}

/** Asks before something that cannot be undone. */
export function ConfirmButton(props: {
  children: ReactNode;
  question: string;
  yes: string;
  no: string;
  onConfirm: () => void;
}) {
  const [asking, setAsking] = useState(false);
  if (!asking) {
    return (
      <button type="button" className="button button-quiet" onClick={() => setAsking(true)}>
        {props.children}
      </button>
    );
  }
  return (
    <span className="confirm" role="alertdialog" aria-label={props.question}>
      <span>{props.question}</span>
      <button
        type="button"
        className="button button-alarm"
        onClick={() => {
          setAsking(false);
          props.onConfirm();
        }}
      >
        {props.yes}
      </button>
      <button type="button" className="button button-quiet" onClick={() => setAsking(false)}>
        {props.no}
      </button>
    </span>
  );
}

export function Section(props: { title: string; aside?: ReactNode; children: ReactNode; className?: string }) {
  const id = useId();
  return (
    <section className={`section ${props.className ?? ""}`} aria-labelledby={id}>
      <header className="section-head">
        <h2 id={id}>{props.title}</h2>
        {props.aside}
      </header>
      {props.children}
    </section>
  );
}
