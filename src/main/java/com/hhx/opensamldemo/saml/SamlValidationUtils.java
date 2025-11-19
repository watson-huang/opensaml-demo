package com.hhx.opensamldemo.saml;

import org.opensaml.saml.saml2.core.Assertion;
import org.opensaml.saml.saml2.core.Attribute;
import org.opensaml.saml.saml2.core.Response;
import org.opensaml.saml.saml2.metadata.IDPSSODescriptor;
import org.opensaml.security.SecurityException;
import org.opensaml.security.credential.Credential;
import org.opensaml.security.crypto.KeySupport;
import org.opensaml.xmlsec.signature.Signature;
import org.opensaml.xmlsec.signature.support.SignatureValidator;
import org.springframework.stereotype.Component;
import org.springframework.util.CollectionUtils;

import java.security.PublicKey;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;

@Component
public class SamlValidationUtils {

    /**
     * 验证SAML Response
     */
    public static void validateResponse(Response response, IDPSSODescriptor idpDescriptor) throws Exception {
        // 1. 验证签名（使用IdP的公钥）
        Assertion assertion = CollectionUtils.firstElement(response.getAssertions());
        Signature signature = assertion.getSignature();
        String nameId = assertion.getSubject().getNameID().getValue();
        Map<String,String> attributes = new HashMap<>();
        for (Attribute attribute : assertion.getAttributeStatements().get(0).getAttributes()) {
            String name = attribute.getName().substring(attribute.getName().lastIndexOf("/") + 1);
            attributes.put(name, attribute.getAttributeValues().get(0).toString());
        };
//        Map<String, List<Object>> attributes = getAssertionAttributes(assertion);'
//        response.getAssertions().get(0).getAttributeStatements().get(0).getAttributes().get(0).getName();
//        if (signature == null) {
//            throw new SecurityException("SAML Response is not signed");
//        }
//        Credential idpCredential = getSigningCredential(idpDescriptor);
//        SignatureValidator.validate(signature, idpCredential);
//
//        // 2. 验证Issuer（必须与IdP元数据中的实体ID一致）
//        String responseIssuer = response.getIssuer().getValue();
//        if (!responseIssuer.equals(SPConstants.SP_ENTITY_ID)) {
//            throw new SecurityException("Invalid Issuer: " + responseIssuer);
//        }

        // 3. 验证有效期（NotBefore <= 当前时间 <= NotOnOrAfter）
//        DateTime now = new org.joda.time.DateTime();
//        if (response.getNotBefore() != null && now.isBefore(response.getNotBefore())) {
//            throw new SecurityException("Response is not yet valid");
//        }
//        if (response.getNotOnOrAfter() != null && now.isAfter(response.getNotOnOrAfter())) {
//            throw new SecurityException("Response has expired");
//        }
    }

    /**
     * 从IdP元数据中获取签名公钥
     */
    private static Credential getSigningCredential(IDPSSODescriptor idpDescriptor) throws Exception {
        Credential credential = Objects.requireNonNull(idpDescriptor.getSignature()).getSigningCredential();
        if (null== credential) {
            throw new SecurityException("No signing credentials found in IdP metadata");
        }
        return credential;
    }
}