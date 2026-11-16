export function graphLabel(name: string, file: boolean): string {
  if (!file || name.length <= 36) return name;
  const parts = name.split("/");
  const basename = parts.pop() || name;
  if (!parts.length || basename.length >= 34) return basename;
  const compact = `${parts[0]}/…/${basename}`;
  return compact.length <= 36 ? compact : `…/${basename}`;
}
