import { loadUsers } from "./api";

export function usersScreen() {
  return loadUsers({ id: "example" });
}
