const nav = document.getElementById('nav');
document.getElementById('burger')?.addEventListener('click', () => nav.classList.toggle('open'));
addEventListener('scroll', () => document.getElementById('hdr')?.classList.toggle('shrink', scrollY > 60), { passive: true });
const io = new IntersectionObserver(es => es.forEach(e => {
  if (e.isIntersecting) {
    e.target.animate([{ opacity: 0, transform: 'translateY(16px)' }, { opacity: 1, transform: 'none' }],
      { duration: 480, easing: 'ease-out', fill: 'both' });
    io.unobserve(e.target);
  }
}), { threshold: .12 });
document.querySelectorAll('.card,.detail,.auth').forEach(el => io.observe(el));
