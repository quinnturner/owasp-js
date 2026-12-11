/**
 * Join a tuple of string, number or bigint literals with a separator.
 *
 * Non-tuple arrays widen to `string`, which keeps `...rest` calls ergonomic.
 */
export type Join<
  T extends readonly (string | number | bigint)[],
  D extends string,
> = T extends readonly []
  ? ""
  : T extends readonly [
        infer Head extends string | number | bigint,
        ...infer Tail extends readonly (string | number | bigint)[],
      ]
    ? Tail extends readonly []
      ? `${Head}`
      : `${Head}${D}${Join<Tail, D>}`
    : string;
