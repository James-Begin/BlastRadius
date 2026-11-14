import { checkout } from './checkout';

export async function placeOrder() {
  return checkout(2);
}
