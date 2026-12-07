package securevault.servidor.modelo;

public class SobreHibrido {
    public String llaveAesCifrada;
    public String iv;
    public String datosCifrados;

    public SobreHibrido() {}

    public SobreHibrido(String llaveAesCifrada, String iv, String datosCifrados) {
        this.llaveAesCifrada = llaveAesCifrada;
        this.iv = iv;
        this.datosCifrados = datosCifrados;
    }
}
