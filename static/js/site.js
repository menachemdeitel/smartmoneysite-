// save highscore for advanced game in localStorage
function saveHighscore(name, score){
  try{
    const key = 'sm_highscores_v1';
    const raw = localStorage.getItem(key) || '[]';
    const arr = JSON.parse(raw);
    const now = Date.now();
    arr.push({name, score, now});
    arr.sort((a,b)=>b.score - a.score);
    localStorage.setItem(key, JSON.stringify(arr.slice(0,20)));
  }catch(e){console.log(e)}
}
