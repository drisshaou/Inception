// Gestion du menu responsive
const menuBtn = document.getElementById('menu-btn');
const mobileMenu = document.getElementById('mobile-menu');

menuBtn.addEventListener('click', () => {
  if (mobileMenu.classList.contains('max-h-0')) {
    mobileMenu.classList.remove('max-h-0', 'p-0');
    mobileMenu.classList.add('max-h-[500px]', 'p-4');
  } else {
    mobileMenu.classList.remove('max-h-[500px]', 'p-4');
    mobileMenu.classList.add('max-h-0', 'p-0');
  }
});
