export async function pollDocument() {
  return fetch("/document-status");
}
