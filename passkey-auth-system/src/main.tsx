import { StrictMode } from 'react';
import { createRoot } from 'react-dom/client';
import { App } from './App';
import { installEnglishValidationMessages } from './lib/english-validation';
import './styles/tokens.css';
import './styles/global.css';
import './styles/research.css';

installEnglishValidationMessages();

createRoot(document.getElementById('root')!).render(
  <StrictMode>
    <App />
  </StrictMode>,
);
