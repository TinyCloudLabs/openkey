import { installFatalHandlers } from './log';

if (process.env.NODE_ENV !== 'test') {
  installFatalHandlers();
}
