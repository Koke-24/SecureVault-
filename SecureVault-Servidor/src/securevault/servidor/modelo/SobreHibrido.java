package securevault.servidor.modelo;

public class SobreHibrido {

    private String llaveAesCifrada;
    private String iv;
    private String datosCifrados;

    public SobreHibrido() {}

    public SobreHibrido(String llaveAesCifrada, String iv, String datosCifrados) {
        this.llaveAesCifrada = llaveAesCifrada;
        this.iv = iv;
        this.datosCifrados = datosCifrados;
    }

    public String getLlaveAesCifrada() {
        return llaveAesCifrada;
    }

    public String getIv() {
        return iv;
    }

    public String getDatosCifrados() {
        return datosCifrados;
    }
}
