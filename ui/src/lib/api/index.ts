// SPDX-License-Identifier: Apache-2.0
import { session } from '../session.svelte';
import { createApi } from './client';

export { ApiError, apiPath, createApi, errorMessage } from './client';
export type { Api } from './client';

/** The app's API client: token from the session; a 401 signs out. */
export const api = createApi({
  getToken: () => session.token,
  onUnauthorized: () => session.signOut('Your session ended (the token was rejected). Sign in again.'),
});
