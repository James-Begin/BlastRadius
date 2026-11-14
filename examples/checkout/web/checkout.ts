export async function checkout(quantity: number) {
  const response = await fetch('/checkout', {
    method: 'POST',
    body: JSON.stringify({ quantity }),
    headers: { 'Content-Type': 'application/json' },
  });
  return response.json();
}
