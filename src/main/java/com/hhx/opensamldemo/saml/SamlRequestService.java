package com.hhx.opensamldemo.saml;

import org.joda.time.DateTime;
import org.opensaml.saml.common.xml.SAMLConstants;
import org.opensaml.saml.saml2.core.AuthnRequest;
import org.opensaml.saml.saml2.core.Issuer;
import org.opensaml.saml.saml2.core.NameIDPolicy;
import org.opensaml.saml.saml2.core.impl.AuthnRequestBuilder;
import org.opensaml.saml.saml2.core.impl.IssuerBuilder;
import org.opensaml.saml.saml2.core.impl.NameIDPolicyBuilder;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Service;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.util.Base64;
import java.util.UUID;
import java.util.zip.Deflater;
import java.util.zip.DeflaterOutputStream;

@Service
public class SamlRequestService {

    @Autowired
    private IdpMetadataManager idpMetadataManager;

    /**
     * 生成SAML AuthnRequest
     */
    public AuthnRequest buildAuthnRequest() throws Exception {
        // 1. 创建AuthnRequest
        AuthnRequest authnRequest = new AuthnRequestBuilder().buildObject();
        // 唯一ID
        authnRequest.setID("_" + UUID.randomUUID());
        // 生成时间
        authnRequest.setIssueInstant(new DateTime());
        // IdP的SSO地址
        authnRequest.setDestination(idpMetadataManager.getIDPSSODescriptor().getSingleSignOnServices().get(0).getLocation());
        authnRequest.setProtocolBinding(SAMLConstants.SAML2_POST_BINDING_URI);
        // ACS地址
        authnRequest.setAssertionConsumerServiceURL(SPConstants.ASSERTION_CONSUMER_SERVICE);

        // 2. 设置Issuer（SP实体ID）
        Issuer issuer = new IssuerBuilder().buildObject();
        issuer.setValue(SPConstants.SP_ENTITY_ID);
        authnRequest.setIssuer(issuer);

        // 3. 设置NameIDPolicy（可选，指定用户标识格式）
        NameIDPolicy nameIDPolicy = new NameIDPolicyBuilder().buildObject();
        nameIDPolicy.setFormat("urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress");
        authnRequest.setNameIDPolicy(nameIDPolicy);

        return authnRequest;
    }

    /**
     * 将AuthnRequest转换为URL参数（用于HTTP Redirect）
     */
    public String getRedirectUrl(AuthnRequest authnRequest) throws Exception {
        // 1. 序列化AuthnRequest为XML
        String xml = OpenSAMLSerializationUtils.serializeSAMLObject(authnRequest);

        // 2. 编码（Base64 + 压缩）
        byte[] compressed = deflate(xml);
        String encoded = Base64.getEncoder().encodeToString(compressed);

        // 3. 拼接URL（IdP的SSO地址 + SAMLRequest参数）
        return authnRequest.getDestination() + "?SAMLRequest=" + URLEncoder.encode(encoded, "UTF-8");
    }

    private static byte[] deflate(String xml) throws Exception {
        try {
            ByteArrayOutputStream b = new ByteArrayOutputStream();
            DeflaterOutputStream deflater = new DeflaterOutputStream(b, new Deflater(Deflater.DEFLATED, true));
            deflater.write(xml.getBytes(StandardCharsets.UTF_8));
            deflater.finish();
            return b.toByteArray();
        }
        catch (IOException ex) {
            throw new Exception("Unable to deflate string", ex);
        }
    }
}
