# Rendayt — APK Android

## 1. Setup
```bash
cd mobile
npm init -y
npm install @capacitor/core @capacitor/cli @capacitor/android @capacitor-community/admob
npx cap init "Rendayt" app.rendayt.mobile --web-dir=../public
npx cap add android
```

## 2. AdMob
- https://admob.google.com → criar app Android
- Anote o App ID e crie um bloco "Rewarded"
- Cole no `capacitor.config.json`
- Adicione ao `android/app/src/main/AndroidManifest.xml`:
  ```xml
  <meta-data android:name="com.google.android.gms.ads.APPLICATION_ID"
             android:value="ca-app-pub-XXXXXXXXXXXXXXXX~YYYYYYYYYY"/>
  ```

## 3. Reportar impressão ao backend (após cada anúncio)
```javascript
await fetch('https://rendayt.onrender.com/api/ads/impression', {
  method: 'POST',
  credentials: 'include',
  headers: { 'Content-Type': 'application/json' },
  body: JSON.stringify({ slot: 'reward', platform: 'app' })
});
```

## 4. Build
```bash
npx cap sync
cd android
./gradlew assembleRelease
```
APK em `android/app/build/outputs/apk/release/`.

## 5. Play Store
- Conta de dev em https://play.google.com/console (US$ 25 único)
- Upload AAB
- Aguardar aprovação
- Só então o AdMob libera anúncios
