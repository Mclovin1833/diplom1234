type ValidatableElement = HTMLInputElement | HTMLSelectElement | HTMLTextAreaElement;

function labelFor(element: ValidatableElement): string {
  if (element instanceof HTMLInputElement) {
    if (element.getAttribute('aria-label')) {
      return element.getAttribute('aria-label') ?? 'this field';
    }
  }

  if (element.id !== '') {
    const label = document.querySelector<HTMLLabelElement>(
      `label[for="${CSS.escape(element.id)}"]`,
    );

    if (label?.textContent?.trim()) {
      return label.textContent.trim();
    }
  }

  return 'this field';
}

function validationMessage(element: ValidatableElement): string {
  const validity = element.validity;
  const label = labelFor(element);

  if (validity.valueMissing) {
    return `Enter ${label}.`;
  }

  if (validity.typeMismatch) {
    if (element instanceof HTMLInputElement && element.type === 'email') {
      return 'Enter a valid email address.';
    }

    return `Enter a valid value for ${label}.`;
  }

  if (validity.patternMismatch) {
    return `Use the requested format for ${label}.`;
  }

  if (validity.tooShort) {
    const minLength =
      element instanceof HTMLInputElement ||
      element instanceof HTMLTextAreaElement
        ? element.minLength
        : 0;

    return `Use at least ${minLength} characters for ${label}.`;
  }

  if (validity.tooLong) {
    const maxLength =
      element instanceof HTMLInputElement ||
      element instanceof HTMLTextAreaElement
        ? element.maxLength
        : 0;

    return `Use no more than ${maxLength} characters for ${label}.`;
  }
  if (validity.rangeUnderflow) {
    return `The value for ${label} is too low.`;
  }

  if (validity.rangeOverflow) {
    return `The value for ${label} is too high.`;
  }

  if (validity.stepMismatch) {
    return `Choose a valid value for ${label}.`;
  }

  if (validity.badInput) {
    return `Enter a valid value for ${label}.`;
  }

  return `Check ${label}.`;
}

let installed = false;

export function installEnglishValidationMessages() {
  if (installed || typeof document === 'undefined') {
    return;
  }

  installed = true;
  document.documentElement.lang = 'en-US';

  document.addEventListener(
    'invalid',
    (event) => {
      const target = event.target;

      if (
        target instanceof HTMLInputElement ||
        target instanceof HTMLSelectElement ||
        target instanceof HTMLTextAreaElement
      ) {
        target.setCustomValidity(validationMessage(target));
      }
    },
    true,
  );

  const clearMessage = (event: Event) => {
    const target = event.target;

    if (
      target instanceof HTMLInputElement ||
      target instanceof HTMLSelectElement ||
      target instanceof HTMLTextAreaElement
    ) {
      target.setCustomValidity('');
    }
  };

  document.addEventListener('input', clearMessage, true);
  document.addEventListener('change', clearMessage, true);
}
