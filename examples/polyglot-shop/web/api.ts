import { OrderRequest } from "./generated/shop";

export function loadUsers(request: OrderRequest) {
  return fetch("http://orders:8000/api/v1/users", { method: "GET" });
}
