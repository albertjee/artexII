export interface CurrentUser {
  id: string;
  name: string;
  username: string;
  email: string;
  avatar: string;
  role: string;
}

export const auth = {
  clearLegacyStorage() {
    if (typeof window !== "undefined") localStorage.removeItem("artex_token");
  },

  async logout() {
    const response = await fetch("/api/auth/logout", { method: "POST" });
    if (!response.ok) throw new Error("Could not sign out");
    this.clearLegacyStorage();
  },

  // The local administration console has one user. Authorization is server-side.
  getCurrentUser(): CurrentUser {
    return { id: "1", name: "ARTEX", username: "ARTEX", email: "", avatar: "", role: "operator" };
  },
};
