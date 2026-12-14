import { createContext, useCallback, useContext, useEffect, useMemo, useState, type ReactNode } from "react";
import { PublicClientApplication, type AccountInfo } from "@azure/msal-browser";
import { api, setTokenProvider } from "../api/client";

export type Role = "viewer" | "developer" | "security_admin";
interface AuthState {
  user: string | null; roles: string[]; ready: boolean; mode: "dev" | "entra";
  loginDev: (user: string, role: Role) => Promise<void>; loginEntra: () => Promise<void>; logout: () => void;
  can: (role: Role) => boolean;
}

const AuthCtx = createContext<AuthState | null>(null);
const MODE = (import.meta.env.VITE_AUTH_MODE ?? "dev") as "dev" | "entra";
const ORDER: Role[] = ["viewer", "developer", "security_admin"];
const STORAGE_KEY = "cg.devToken";

let msal: PublicClientApplication | null = null;
function getMsal() {
  if (!msal) {
    msal = new PublicClientApplication({
      auth: {
        clientId: import.meta.env.VITE_ENTRA_CLIENT_ID ?? "",
        authority: `https://login.microsoftonline.com/${import.meta.env.VITE_ENTRA_TENANT_ID ?? "common"}`,
        redirectUri: window.location.origin,
      },
      cache: { cacheLocation: "sessionStorage" },
    });
  }
  return msal;
}
const SCOPES = [import.meta.env.VITE_ENTRA_API_SCOPE ?? ""].filter(Boolean);

function decode(token: string): { sub?: string; name?: string; roles?: string[] } {
  try { return JSON.parse(atob(token.split(".")[1].replace(/-/g, "+").replace(/_/g, "/"))); } catch { return {}; }
}

export function AuthProvider({ children }: { children: ReactNode }) {
  const [user, setUser] = useState<string | null>(null);
  const [roles, setRoles] = useState<string[]>([]);
  const [ready, setReady] = useState(false);

  const applyDevToken = useCallback((token: string | null) => {
    if (!token) { setUser(null); setRoles([]); setTokenProvider(null); return; }
    const c = decode(token);
    setUser(c.name ?? c.sub ?? "user");
    setRoles(c.roles ?? []);
    setTokenProvider(async () => token);
  }, []);

  useEffect(() => {
    (async () => {
      if (MODE === "dev") {
        applyDevToken(sessionStorage.getItem(STORAGE_KEY));
      } else {
        const app = getMsal();
        await app.initialize();
        const account: AccountInfo | undefined = app.getAllAccounts()[0];
        if (account) {
          setUser(account.name ?? account.username);
          setRoles((account.idTokenClaims?.roles as string[]) ?? []);
          setTokenProvider(async () => (await app.acquireTokenSilent({ scopes: SCOPES, account })).accessToken);
        }
      }
      setReady(true);
    })();
  }, [applyDevToken]);

  const loginDev = useCallback(async (u: string, role: Role) => {
    const res = await api.post("/api/v1/auth/dev-token", { user: u, role });
    sessionStorage.setItem(STORAGE_KEY, res.data.access_token);
    applyDevToken(res.data.access_token);
  }, [applyDevToken]);

  const loginEntra = useCallback(async () => {
    const app = getMsal();
    const r = await app.loginPopup({ scopes: SCOPES });
    setUser(r.account.name ?? r.account.username);
    const tok = await app.acquireTokenSilent({ scopes: SCOPES, account: r.account });
    setRoles(decode(tok.accessToken).roles ?? []);
    setTokenProvider(async () => (await app.acquireTokenSilent({ scopes: SCOPES, account: r.account })).accessToken);
  }, []);

  const logout = useCallback(() => {
    sessionStorage.removeItem(STORAGE_KEY);
    applyDevToken(null);
    if (MODE === "entra") getMsal().logoutPopup().catch(() => undefined);
  }, [applyDevToken]);

  const can = useCallback((role: Role) => roles.some((r) => ORDER.includes(r as Role) && ORDER.indexOf(r as Role) >= ORDER.indexOf(role)), [roles]);

  const value = useMemo(() => ({ user, roles, ready, mode: MODE, loginDev, loginEntra, logout, can }),
    [user, roles, ready, loginDev, loginEntra, logout, can]);
  return <AuthCtx.Provider value={value}>{children}</AuthCtx.Provider>;
}

export function useAuth() {
  const ctx = useContext(AuthCtx);
  if (!ctx) throw new Error("useAuth outside AuthProvider");
  return ctx;
}
