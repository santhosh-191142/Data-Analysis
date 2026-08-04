function copyCode(buttonElement, textToCopy) {
  navigator.clipboard.writeText(textToCopy).then(() => {
    const originalText = buttonElement.innerHTML;
    buttonElement.innerHTML = '✓ Copied!';
    buttonElement.style.background = '#10b981';
    buttonElement.style.color = '#ffffff';
    
    setTimeout(() => {
      buttonElement.innerHTML = originalText;
      buttonElement.style.background = '';
      buttonElement.style.color = '';
    }, 2000);
  }).catch(err => {
    console.error('Failed to copy: ', err);
  });
}

document.addEventListener('DOMContentLoaded', () => {
  console.log('Wazuh Dashboard Diagnostic Hub initialized for 192.168.0.159');
});
