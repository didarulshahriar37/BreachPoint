"use client";

import {
  createContext,
  useCallback,
  useContext,
  useEffect,
  useState,
} from "react";
import { apiFetch } from "@/lib/api";
import {
  clearAuthSession,
  getStoredToken,
  getStoredUser,
  setAuthSession,
} from "@/lib/auth";

const AuthContext = createContext(null);

export function AuthProvider({ children }) {
  const [token, setToken] = useState(null);
  const [user, setUser] = useState(null);
  const [loading, setLoading] = useState(true);

  useEffect(() => {
    let active = true;

    async function hydrateSession() {
      const savedToken = getStoredToken();
      if (!savedToken) {
        if (active) {
          setLoading(false);
        }
        return;
      }

      const cachedUser = getStoredUser();
      if (active) {
        setToken(savedToken);
        if (cachedUser) {
          setUser(cachedUser);
        }
      }

      try {
        const me = await apiFetch("/auth/me", { token: savedToken });
        if (!active) return;
        setAuthSession(savedToken, me);
        setToken(savedToken);
        setUser(me);
      } catch (err) {
        if (!active) return;
        if (err.status === 401 || err.status === 403) {
          clearAuthSession();
          setToken(null);
          setUser(null);
        }
      } finally {
        if (active) {
          setLoading(false);
        }
      }
    }

    hydrateSession();
    return () => {
      active = false;
    };
  }, []);

  const login = useCallback(async (email, password) => {
    const data = await apiFetch("/auth/login", {
      method: "POST",
      body: JSON.stringify({ email, password }),
      token: null,
    });
    setAuthSession(data.access_token, data.user);
    setToken(data.access_token);
    setUser(data.user);
    return data;
  }, []);

  const register = useCallback(async (email, password) => {
    const data = await apiFetch("/auth/register", {
      method: "POST",
      body: JSON.stringify({ email, password }),
      token: null,
    });
    setAuthSession(data.access_token, data.user);
    setToken(data.access_token);
    setUser(data.user);
    return data;
  }, []);

  const completeOAuthLogin = useCallback(async (accessToken) => {
    const me = await apiFetch("/auth/me", { token: accessToken });
    setAuthSession(accessToken, me);
    setToken(accessToken);
    setUser(me);
    return me;
  }, []);

  const logout = useCallback(async () => {
    const currentToken = token || getStoredToken();
    try {
      if (currentToken) {
        await apiFetch("/auth/logout", {
          method: "POST",
          token: currentToken,
        });
      }
    } catch {
      // Clear local session even if the token is already expired or server is unreachable.
    } finally {
      clearAuthSession();
      setToken(null);
      setUser(null);
    }
  }, [token]);

  return (
    <AuthContext.Provider
      value={{
        token,
        user,
        loading,
        isAuthenticated: Boolean(token && user),
        login,
        register,
        completeOAuthLogin,
        logout,
      }}
    >
      {children}
    </AuthContext.Provider>
  );
}

export function useAuth() {
  const ctx = useContext(AuthContext);
  if (!ctx) {
    throw new Error("useAuth must be used inside an AuthProvider");
  }
  return ctx;
}
