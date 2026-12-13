import React from "react";

export function Loading({ label = "Loading" }) {
  return (
    <div className="state" role="status">
      <span className="state__spinner" aria-hidden="true" />
      <span className="state__label">{label}</span>
    </div>
  );
}

export function Failure({ error, onRetry, title = "Request failed" }) {
  return (
    <div className="state state--error" role="alert">
      <p className="state__title">{title}</p>
      <p className="state__detail">{error && error.message ? error.message : String(error)}</p>
      {onRetry ? (
        <button type="button" className="btn" onClick={onRetry}>
          Try again
        </button>
      ) : null}
    </div>
  );
}

export function Empty({ title, detail }) {
  return (
    <div className="state state--empty">
      <p className="state__title">{title}</p>
      {detail ? <p className="state__detail">{detail}</p> : null}
    </div>
  );
}
