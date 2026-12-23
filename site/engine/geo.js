export const CITIES = {
  Chennai: [13.0827, 80.2707], Mumbai: [19.076, 72.8777], Bengaluru: [12.9716, 77.5946],
  Delhi: [28.7041, 77.1025], Hyderabad: [17.385, 78.4867], Pune: [18.5204, 73.8567],
  Singapore: [1.3521, 103.8198], London: [51.5074, -0.1278], 'New York': [40.7128, -74.006],
  Frankfurt: [50.1109, 8.6821], Moscow: [55.7558, 37.6173], Lagos: [6.5244, 3.3792],
};
export const CITY_NAMES = Object.keys(CITIES);

const rad = Math.PI / 180;
const cache = new Map();

export function haversineKm(a, b) {
  if (a === b) return 0;
  const key = a < b ? `${a}|${b}` : `${b}|${a}`;
  let km = cache.get(key);
  if (km === undefined) {
    const [lat1, lon1] = CITIES[a], [lat2, lon2] = CITIES[b];
    const dPhi = (lat2 - lat1) * rad, dLam = (lon2 - lon1) * rad;
    const h = Math.sin(dPhi / 2) ** 2
      + Math.cos(lat1 * rad) * Math.cos(lat2 * rad) * Math.sin(dLam / 2) ** 2;
    km = 2 * 6371 * Math.asin(Math.sqrt(h));
    cache.set(key, km);
  }
  return km;
}
