package android.hardware.powersense;

@VintfStability
interface IPowerSense {
    /** JSON: {"enabled":bool,"cap0":kHz,"cap1":kHz,"cap2":kHz,
     *         "soc":"..","therm":"..","chrg":"..","zone":".."} */
    @utf8InCpp String getConfig();
    void setConfig(@utf8InCpp String json);
    /** справка для UI: стоковые максимумы и частотные таблицы кластеров (JSON) */
    @utf8InCpp String getInfo();
}
