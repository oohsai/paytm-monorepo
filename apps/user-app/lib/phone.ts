export const isPhoneNumber = (value: string) => /^\d{10}$/.test(value);

// bcrypt ignores all bytes after the 72nd.
export const isPassword = (value: string) =>
  value.length >= 8 && new TextEncoder().encode(value).length <= 72;
