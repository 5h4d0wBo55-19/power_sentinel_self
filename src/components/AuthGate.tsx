import React, { useState } from "react";
import { ArrowRight, CheckCircle2, KeyRound, Mail, ShieldCheck, UserPlus } from "lucide-react";
import type { AuthUser } from "../types";

interface AuthGateProps {
  onAuthenticated: (token: string, user: AuthUser) => void;
}

async function postJsonWithRetry(
  url: string,
  body: Record<string, unknown>,
  retries = 2
): Promise<{ ok: boolean; status: number; data: Record<string, unknown>; rawText?: string }> {
  let lastError: unknown = null;
  for (let attempt = 0; attempt <= retries; attempt++) {
    try {
      const res = await fetch(url, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(body),
      });
      const text = await res.text();
      let parsed: Record<string, unknown> = {};
      if (text) {
        try {
          parsed = JSON.parse(text) as Record<string, unknown>;
        } catch {
          // Non-JSON gateway/startup response (e.g. 502/503 HTML)
          if ((res.status === 502 || res.status === 503 || res.status === 504) && attempt < retries) {
            await new Promise((r) => setTimeout(r, 700 * (attempt + 1)));
            continue;
          }
          return {
            ok: false,
            status: res.status,
            data: {
              error: `Server returned HTTP ${res.status} while warming up. Please try again in a moment.`,
            },
            rawText: text,
          };
        }
      }
      if ((res.status === 502 || res.status === 503 || res.status === 504) && attempt < retries) {
        await new Promise((r) => setTimeout(r, 700 * (attempt + 1)));
        continue;
      }
      return { ok: res.ok, status: res.status, data: parsed };
    } catch (err) {
      lastError = err;
      if (attempt < retries) {
        await new Promise((r) => setTimeout(r, 700 * (attempt + 1)));
        continue;
      }
    }
  }
  const msg = lastError instanceof Error ? lastError.message : "Connection refused or timed out";
  return {
    ok: false,
    status: 0,
    data: { error: `Unable to reach SENTINEL API (${msg}). Please retry in a moment.` },
  };
}

export const AuthGate: React.FC<AuthGateProps> = ({ onAuthenticated }) => {
  const [mode, setMode] = useState<"signin" | "signup">("signup");
  const [step, setStep] = useState<"email" | "otp">("email");
  const [name, setName] = useState("");
  const [email, setEmail] = useState("");
  const [otpCode, setOtpCode] = useState("");
  const [previewOtp, setPreviewOtp] = useState<string | null>(null);
  const [infoMessage, setInfoMessage] = useState<string | null>(null);
  const [errorMessage, setErrorMessage] = useState<string | null>(null);
  const [loading, setLoading] = useState(false);

  async function handleRequestOtp(e: React.FormEvent) {
    e.preventDefault();
    setErrorMessage(null);
    setInfoMessage(null);
    setPreviewOtp(null);
    setLoading(true);

    try {
      const result = await postJsonWithRetry("/api/auth/request-otp", {
        email: email.trim(),
        name: name.trim(),
        purpose: mode,
      });
      if (!result.ok) {
        setErrorMessage(String(result.data.error || `Request failed (HTTP ${result.status}).`));
        return;
      }
      setInfoMessage(String(result.data.message || `6-digit verification code sent to ${email}`));
      if (result.data.deliveryMode === "sandbox-preview" && result.data.previewOtp) {
        setPreviewOtp(String(result.data.previewOtp));
      }
      setStep("otp");
    } finally {
      setLoading(false);
    }
  }

  async function handleVerifyOtp(e: React.FormEvent) {
    e.preventDefault();
    setErrorMessage(null);
    setLoading(true);

    try {
      const result = await postJsonWithRetry("/api/auth/verify-otp", {
        email: email.trim(),
        code: otpCode.trim(),
      });
      if (!result.ok) {
        setErrorMessage(String(result.data.error || "Verification failed."));
        return;
      }
      onAuthenticated(String(result.data.token), result.data.user as AuthUser);
    } finally {
      setLoading(false);
    }
  }

  return (
    <div className="relative z-10 min-h-screen flex items-center justify-center px-6 py-12">
      <div className="w-full max-w-5xl grid grid-cols-1 lg:grid-cols-12 gap-8 items-stretch">
        {/* Left Operational Overview */}
        <section className="lg:col-span-6 glass-panel rounded-2xl p-8 flex flex-col justify-between">
          <div>
            <div className="flex items-center gap-3 text-sm font-medium text-cyan-300 mb-6">
              <ShieldCheck className="w-5 h-5 text-cyan-400" />
              <span>SENTINEL Autonomous Operations</span>
            </div>
            <h1 className="text-3xl sm:text-4xl font-bold tracking-tight text-white leading-tight text-balance mb-4">
              AI Infrastructure Control, Web Vitals &amp; Traffic Defense
            </h1>
            <p className="text-slate-300 text-base leading-relaxed mb-8">
              Verify your operator identity via one-time email passcode to monitor any live URL or microservice, analyze LCP, TBT, and Speed Index bottlenecks, and execute autonomous recovery workflows.
            </p>
          </div>

          <div className="space-y-4 pt-6 border-t border-white/10">
            <div className="flex items-baseline justify-between text-sm">
              <span className="text-slate-300">Performance Priority</span>
              <span className="font-mono text-cyan-300">LCP · TBT · Speed Index</span>
            </div>
            <div className="flex items-baseline justify-between text-sm">
              <span className="text-slate-300">Multi-Language Stack</span>
              <span className="font-mono text-emerald-300">TypeScript · Python · C</span>
            </div>
            <div className="flex items-baseline justify-between text-sm">
              <span className="text-slate-300">Traffic Safety Scanner</span>
              <span className="font-mono text-rose-300">Shannon Entropy · Header Audit</span>
            </div>
          </div>
        </section>

        {/* Right Email OTP Sign In / Sign Up Panel */}
        <section className="lg:col-span-6 glass-panel-bright rounded-2xl p-8 flex flex-col justify-center">
          <div className="flex items-center gap-1 p-1 rounded-xl bg-slate-950/60 border border-white/10 mb-6">
            <button
              type="button"
              onClick={() => {
                setMode("signup");
                setStep("email");
                setErrorMessage(null);
                setInfoMessage(null);
              }}
              className={`flex-1 py-2.5 px-4 rounded-lg text-sm font-semibold transition-colors whitespace-nowrap ${
                mode === "signup"
                  ? "bg-gradient-to-r from-cyan-500 to-blue-500 text-slate-950 shadow-lg shadow-cyan-500/25"
                  : "text-slate-300 hover:text-white"
              }`}
            >
              Sign Up
            </button>
            <button
              type="button"
              onClick={() => {
                setMode("signin");
                setStep("email");
                setErrorMessage(null);
                setInfoMessage(null);
              }}
              className={`flex-1 py-2.5 px-4 rounded-lg text-sm font-semibold transition-colors whitespace-nowrap ${
                mode === "signin"
                  ? "bg-gradient-to-r from-cyan-500 to-blue-500 text-slate-950 shadow-lg shadow-cyan-500/25"
                  : "text-slate-300 hover:text-white"
              }`}
            >
              Sign In
            </button>
          </div>

          <div className="mb-6">
            <h2 className="text-2xl font-bold text-white">
              {step === "email"
                ? mode === "signup"
                  ? "Create Operator Account"
                  : "Sign In with Email OTP"
                : "Verify Your Email Code"}
            </h2>
            <p className="text-sm text-slate-300 mt-1">
              {step === "email"
                ? "We will send a 6-digit verification passcode to your inbox."
                : `Enter the 6-digit code dispatched to ${email}`}
            </p>
          </div>

          {errorMessage && (
            <div className="mb-4 p-3.5 rounded-xl bg-rose-500/15 border border-rose-400/40 text-rose-200 text-sm">
              {errorMessage}
            </div>
          )}

          {infoMessage && (
            <div className="mb-4 p-3.5 rounded-xl bg-emerald-500/15 border border-emerald-400/40 text-emerald-200 text-sm">
              {infoMessage}
            </div>
          )}

          {previewOtp && (
            <div className="mb-5 p-4 rounded-xl bg-amber-500/15 border border-amber-400/45 flex items-center justify-between gap-4">
              <div>
                <div className="text-xs font-semibold text-amber-300">Sandbox Email Inbox</div>
                <div className="text-sm text-slate-200 mt-0.5">
                  Verification code: <span className="font-mono font-bold text-amber-200 text-base tracking-widest">{previewOtp}</span>
                </div>
              </div>
              <button
                type="button"
                onClick={() => setOtpCode(previewOtp)}
                className="px-3.5 py-2 rounded-lg bg-amber-400 text-slate-950 text-xs font-bold hover:bg-amber-300 transition-colors whitespace-nowrap shrink-0 cursor-pointer"
              >
                Use Code
              </button>
            </div>
          )}

          {step === "email" ? (
            <form onSubmit={handleRequestOtp} className="space-y-4">
              {mode === "signup" && (
                <div>
                  <label htmlFor="auth-name" className="block text-sm font-medium text-slate-200 mb-1.5">
                    Full Name
                  </label>
                  <div className="relative">
                    <UserPlus className="w-4 h-4 text-slate-400 absolute left-3.5 top-1/2 -translate-y-1/2" />
                    <input
                      id="auth-name"
                      type="text"
                      required
                      value={name}
                      onChange={(e) => setName(e.target.value)}
                      placeholder="Alex Mercer"
                      className="w-full glass-input rounded-xl pl-10 pr-4 py-3 text-sm text-white placeholder:text-slate-500"
                    />
                  </div>
                </div>
              )}

              <div>
                <label htmlFor="auth-email" className="block text-sm font-medium text-slate-200 mb-1.5">
                  Work or Personal Email
                </label>
                <div className="relative">
                  <Mail className="w-4 h-4 text-slate-400 absolute left-3.5 top-1/2 -translate-y-1/2" />
                  <input
                    id="auth-email"
                    type="email"
                    required
                    value={email}
                    onChange={(e) => setEmail(e.target.value)}
                    placeholder="operator@company.com"
                    className="w-full glass-input rounded-xl pl-10 pr-4 py-3 text-sm text-white placeholder:text-slate-500"
                  />
                </div>
              </div>

              <button
                type="submit"
                disabled={loading}
                className="w-full py-3 px-5 rounded-xl bg-gradient-to-r from-cyan-400 via-sky-400 to-emerald-400 text-slate-950 font-bold text-sm flex items-center justify-center gap-2 hover:brightness-110 transition-all disabled:opacity-60 cursor-pointer"
              >
                <span>{loading ? "Sending OTP..." : "Send Email OTP"}</span>
                <ArrowRight className="w-4 h-4" />
              </button>
            </form>
          ) : (
            <form onSubmit={handleVerifyOtp} className="space-y-4">
              <div>
                <label htmlFor="auth-otp" className="block text-sm font-medium text-slate-200 mb-1.5">
                  6-Digit One-Time Code
                </label>
                <div className="relative">
                  <KeyRound className="w-4 h-4 text-cyan-400 absolute left-3.5 top-1/2 -translate-y-1/2" />
                  <input
                    id="auth-otp"
                    type="text"
                    inputMode="numeric"
                    maxLength={6}
                    required
                    value={otpCode}
                    onChange={(e) => setOtpCode(e.target.value.replace(/\D/g, ""))}
                    placeholder="123456"
                    className="w-full glass-input rounded-xl pl-10 pr-4 py-3 font-mono text-lg tracking-[0.35em] text-white placeholder:text-slate-500"
                  />
                </div>
              </div>

              <button
                type="submit"
                disabled={loading || otpCode.length !== 6}
                className="w-full py-3 px-5 rounded-xl bg-gradient-to-r from-emerald-400 to-cyan-400 text-slate-950 font-bold text-sm flex items-center justify-center gap-2 hover:brightness-110 transition-all disabled:opacity-50 cursor-pointer"
              >
                <CheckCircle2 className="w-4 h-4" />
                <span>{loading ? "Verifying..." : "Verify & Enter Console"}</span>
              </button>

              <div className="flex items-center justify-between pt-2 text-xs text-slate-400">
                <button
                  type="button"
                  onClick={() => {
                    setStep("email");
                    setOtpCode("");
                    setErrorMessage(null);
                  }}
                  className="hover:text-cyan-300 transition-colors cursor-pointer"
                >
                  Change email address
                </button>
                <button
                  type="button"
                  onClick={(e) => void handleRequestOtp(e as unknown as React.FormEvent)}
                  className="hover:text-cyan-300 transition-colors cursor-pointer"
                >
                  Resend code
                </button>
              </div>
            </form>
          )}
        </section>
      </div>
    </div>
  );
};
