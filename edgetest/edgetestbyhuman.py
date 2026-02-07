import numpy as np
from PIL import Image
import matplotlib.pyplot as plt
img=Image.open('logo.png')
img=np.array(img)
img=img[:,:,:3]
def rgb2gray(rgbimg):
    return np.dot(rgbimg[...,:3], [0.2989, 0.5870, 0.1140])
def sobel_filter(grayimage):
    Kx = np.array([[-1, 0, 1], 
                   [-2, 0, 2], 
                   [-1, 0, 1]])
    Ky = np.array([[1, 2, 1], 
                   [0, 0, 0], 
                   [-1, -2, -1]])
    Ix = np.zeros(grayimage.shape) #创建用0填充的数组
    Iy = np.zeros(grayimage.shape)
    for i in range(1, grayimage.shape[0] - 1):
        for j in range(1, grayimage.shape[1] - 1):
            Ix[i, j] = np.sum(Kx * grayimage[i-1:i+2, j-1:j+2])
            Iy[i, j] = np.sum(Ky * grayimage[i-1:i+2, j-1:j+2])
    G = np.hypot(Ix, Iy)
    G = (G / G.max()) * 255
    return G
def turn2blackorwhite(image):
    for i in range(image.shape[0]):
        for j in range(image.shape[1]):
            if image[i,j]>128:
                image[i,j]=255
            else:
                image[i,j]=0
    return image
def main():
    gray_image = rgb2gray(img)
    edge_image = sobel_filter(gray_image)
    edge_image=turn2blackorwhite(edge_image)
    plt.imshow(edge_image, cmap='gray')
    plt.title('Edge Detection')
    plt.show()
    output_path = 'edge_image.png'
    edge_image_pil = Image.fromarray(edge_image.astype(np.uint8))
    edge_image_pil.save(output_path)
if __name__ == '__main__':
    main()